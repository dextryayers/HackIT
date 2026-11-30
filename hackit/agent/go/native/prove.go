package native

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// ProveWebExploits runs the live exploit validators and returns only proofs
// that carried real evidence.  A failed probe is intentionally omitted: the
// pipeline records unverified signals separately instead of turning every
// closed door into a finding.
func ProveWebExploits(baseURL string, params map[string]string) []*ExploitProof {
	baseURL = strings.TrimSpace(baseURL)
	if baseURL == "" {
		return nil
	}
	if len(params) == 0 {
		params = guessParams(baseURL)
	}
	if len(params) == 0 {
		// The endpoint has no query string.  Exercise the names that most
		// commonly carry server-side lookups, but keep the set small so one
		// proof run cannot turn into an unbounded payload sweep.
		params = map[string]string{"id": "1", "url": "1", "file": "1"}
	}

	proofs := make([]*ExploitProof, 0)
	seen := map[string]bool{}
	add := func(proof *ExploitProof) {
		if proof == nil || !proof.Success {
			return
		}
		key := proof.VulnID + "|" + proof.Target + "|" + proof.Parameter
		if seen[key] {
			return
		}
		seen[key] = true
		proofs = append(proofs, proof)
	}

	for _, result := range TestSQLi(baseURL, params, 5) {
		if !result.Vulnerable {
			continue
		}
		add(&ExploitProof{
			VulnID:    "SQLI",
			Technique: "SQL injection (live differential)",
			Parameter: result.Parameter,
			Payload:   result.Payload,
			Target:    result.Endpoint,
			Success:   true,
			Evidence:  result.Evidence,
			Reproduce: curlProof(result.Endpoint, result.Parameter, result.Payload),
		})
	}

	for _, result := range TestLFI(baseURL, params) {
		if !result.Vulnerable {
			continue
		}
		add(&ExploitProof{
			VulnID:    "LFI",
			Technique: "Local file inclusion (live file read)",
			Parameter: result.Parameter,
			Payload:   result.Payload,
			Target:    result.Endpoint,
			Success:   true,
			Evidence:  result.Evidence,
			Reproduce: curlProof(result.Endpoint, result.Parameter, result.Payload),
		})
	}

	for _, result := range TestSSTI(baseURL, params) {
		if !result.Vulnerable {
			continue
		}
		add(&ExploitProof{
			VulnID:    "SSTI",
			Technique: "Server-side template injection (evaluated expression)",
			Parameter: result.Parameter,
			Payload:   result.Payload,
			Target:    result.Endpoint,
			Success:   true,
			Evidence:  result.Evidence,
			Reproduce: curlProof(result.Endpoint, result.Parameter, result.Payload),
		})
	}

	for _, result := range TestCmdInjection(baseURL, params) {
		if !result.Vulnerable {
			continue
		}
		add(&ExploitProof{
			VulnID:    "RCE-CMD",
			Technique: "OS command injection (live command output)",
			Parameter: result.Parameter,
			Payload:   result.Payload,
			Target:    result.Endpoint,
			Success:   true,
			Evidence:  result.Evidence,
			Reproduce: curlProof(result.Endpoint, result.Parameter, result.Payload),
		})
	}

	for _, result := range TestNoSQLi(baseURL, params) {
		if !result.Vulnerable {
			continue
		}
		add(&ExploitProof{
			VulnID:    "NOSQLI",
			Technique: "NoSQL injection (live error/differential)",
			Parameter: result.Parameter,
			Payload:   result.Payload,
			Target:    result.Endpoint,
			Success:   true,
			Evidence:  result.Evidence,
			Reproduce: curlProof(result.Endpoint, result.Parameter, result.Payload),
		})
	}

	for _, result := range TestSSRF(baseURL, params) {
		if !result.Success {
			continue
		}
		parameter := result.Parameter
		if parameter == "" {
			parameter = "url"
		}
		add(&ExploitProof{
			VulnID:    "SSRF",
			Technique: "Server-side request forgery (internal service response)",
			Parameter: parameter,
			Payload:   result.Payload,
			Target:    result.Endpoint,
			Success:   true,
			Evidence:  result.Evidence,
			Reproduce: curlProof(result.Endpoint, parameter, result.Payload),
		})
	}

	for _, result := range TestOpenRedirect(baseURL, params) {
		if !result.Success {
			continue
		}
		parameter := result.Parameter
		if parameter == "" {
			parameter = "url"
		}
		add(&ExploitProof{
			VulnID:    "OPEN-REDIRECT",
			Technique: "Open redirect (off-host Location header)",
			Parameter: parameter,
			Payload:   result.Payload,
			Target:    result.Endpoint,
			Success:   true,
			Evidence:  result.Evidence,
			Reproduce: curlProof(result.Endpoint, parameter, result.Payload),
		})
	}

	// CVE-specific validators run once per target; they already require live
	// file/secret evidence and never report a bare status code.
	add(ValidateApacheTraversal(baseURL))
	for _, proof := range ValidateSpringActuatorRCE(baseURL) {
		add(proof)
	}

	return proofs
}

// ProveServiceExploits checks the services that can be proven without a web
// application layer.  It only reports protocols for ports that were actually
// reached.
func ProveServiceExploits(host string, ports []int) []*ExploitProof {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil
	}
	proofs := make([]*ExploitProof, 0)
	seen := map[string]bool{}
	add := func(proof *ExploitProof) {
		if proof == nil || !proof.Success || seen[proof.VulnID+"|"+proof.Target] {
			return
		}
		seen[proof.VulnID+"|"+proof.Target] = true
		proofs = append(proofs, proof)
	}

	for _, port := range ports {
		switch port {
		case 6379:
			add(ValidateRedisNoAuth(host, port))
		case 27017:
			add(ValidateMongoNoAuth(host, port))
		case 21:
			finding := ProbeAnonymousFTP(host, port)
			if finding != nil {
				add(&ExploitProof{
					VulnID:    finding.ID,
					Technique: "Anonymous FTP login (live)",
					Target:    net.JoinHostPort(host, strconv.Itoa(port)),
					Success:   true,
					Evidence:  finding.Evidence,
					Reproduce: finding.Reproduce,
				})
			}
		}
	}

	return proofs
}

// ProveExploits is the worker entry point: parse the target and run the
// applicable live checks.  It returns deduplicated proofs in stable order.
func ProveExploits(target string) []*ExploitProof {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil
	}
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	parsed, err := url.Parse(target)
	if err != nil {
		return nil
	}

	proofs := ProveWebExploits(target, nil)
	ports := make([]int, 0, 1)
	if parsed.Port() != "" {
		if port, err := strconv.Atoi(parsed.Port()); err == nil {
			ports = append(ports, port)
		}
	}
	proofs = append(proofs, ProveServiceExploits(parsed.Hostname(), ports)...)
	return proofs
}

func curlProof(endpoint, parameter, payload string) string {
	return fmt.Sprintf("curl -s -G --data-urlencode %q %q",
		parameter+"="+payload, endpoint)
}
