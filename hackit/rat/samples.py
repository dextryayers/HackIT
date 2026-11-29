"""Minimal valid carriers, embedded so `make file` works on a bare box.

Each blob opens in its native viewer/handler; the injector appends, packs or
embeds the payload. Text formats stay text; html/js stay executable.
"""
from __future__ import annotations

import base64
import os
import tempfile

SAMPLES = {
    "s.apk": (
        "UEsDBBQAAAAAADWedV0QL0+DFwAAABcAAAATAAAAQW5kcm9pZE1hbmlmZXN0LnhtbDxtYW5pZmVzdCBwYWNrYWdlPSJ4Ii8+UEsD"
        "BBQAAAAAADWedV255PsxCAAAAAgAAAALAAAAY2xhc3Nlcy5kZXhkZXgKMDM1AFBLAQIUAxQAAAAAADWedV0QL0+DFwAAABcAAAAT"
        "AAAAAAAAAAAAAACAAQAAAABBbmRyb2lkTWFuaWZlc3QueG1sUEsBAhQDFAAAAAAANZ51Xbnk+zEIAAAACAAAAAsAAAAAAAAAAAAA"
        "AIABSAAAAGNsYXNzZXMuZGV4UEsFBgAAAAACAAIAegAAAHkAAAAAAA=="
    ),
    "s.bmp": (
        "Qk32AAAAAAAAADYAAAAoAAAACAAAAAgAAAABABgAAAAAAMAAAADEDgAAxA4AAAAAAAAAAAAAMjwKMjwKMjwKMjwKMjwKMjwKMjwK"
        "MjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwK"
        "MjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwKMjwK"
        "MjwKMjwKMjwKMjwKMjwKMjwKMjwK"
    ),
    "s.csv": (
        "YSxiCjEsMgo="
    ),
    "s.epub": (
        "UEsDBBQAAAAAADWedV1vYassFAAAABQAAAAIAAAAbWltZXR5cGVhcHBsaWNhdGlvbi9lcHViK3ppcFBLAwQUAAAAAAA1nnVdHgvX"
        "yd0AAADdAAAAFgAAAE1FVEEtSU5GL2NvbnRhaW5lci54bWw8P3htbCB2ZXJzaW9uPSIxLjAiPz48Y29udGFpbmVyIHZlcnNpb249"
        "IjEuMCIgeG1sbnM9InVybjpvYXNpczpuYW1lczp0YzpvcGVuZG9jdW1lbnQ6eG1sbnM6Y29udGFpbmVyIj48cm9vdGZpbGVzPjxy"
        "b290ZmlsZSBmdWxsLXBhdGg9Ik9FQlBTL2NvbnRlbnQub3BmIiBtZWRpYS10eXBlPSJhcHBsaWNhdGlvbi9vZWJwcy1wYWNrYWdl"
        "K3htbCIvPjwvcm9vdGZpbGVzPjwvY29udGFpbmVyPlBLAwQUAAAAAAA1nnVdOfSwf4wBAACMAQAAEQAAAE9FQlBTL2NvbnRlbnQu"
        "b3BmPD94bWwgdmVyc2lvbj0iMS4wIj8+PHBhY2thZ2UgeG1sbnM9Imh0dHA6Ly93d3cuaWRwZi5vcmcvMjAwNy9vcGYiIHZlcnNp"
        "b249IjMuMCIgdW5pcXVlLWlkZW50aWZpZXI9ImlkIj48bWV0YWRhdGEgeG1sbnM6ZGM9Imh0dHA6Ly9wdXJsLm9yZy9kYy9lbGVt"
        "ZW50cy8xLjEvIj48ZGM6dGl0bGU+Y2FycmllcjwvZGM6dGl0bGU+PGRjOmlkZW50aWZpZXIgaWQ9ImlkIj54PC9kYzppZGVudGlm"
        "aWVyPjxkYzpsYW5ndWFnZT5lbjwvZGM6bGFuZ3VhZ2U+PC9tZXRhZGF0YT48bWFuaWZlc3Q+PGl0ZW0gaWQ9InQiIGhyZWY9InQu"
        "eGh0bWwiIG1lZGlhLXR5cGU9ImFwcGxpY2F0aW9uL3hodG1sK3htbCIvPjwvbWFuaWZlc3Q+PHNwaW5lPjxpdGVtcmVmIGlkcmVm"
        "PSJ0Ii8+PC9zcGluZT48L3BhY2thZ2U+UEsDBBQAAAAAADWedV0WcwD8TQAAAE0AAAANAAAAT0VCUFMvdC54aHRtbDxodG1sIHht"
        "bG5zPSJodHRwOi8vd3d3LnczLm9yZy8xOTk5L3hodG1sIj48Ym9keT48cD5jYXJyaWVyPC9wPjwvYm9keT48L2h0bWw+UEsBAhQD"
        "FAAAAAAANZ51XW9hqywUAAAAFAAAAAgAAAAAAAAAAAAAAIABAAAAAG1pbWV0eXBlUEsBAhQDFAAAAAAANZ51XR4L18ndAAAA3QAA"
        "ABYAAAAAAAAAAAAAAIABOgAAAE1FVEEtSU5GL2NvbnRhaW5lci54bWxQSwECFAMUAAAAAAA1nnVdOfSwf4wBAACMAQAAEQAAAAAA"
        "AAAAAAAAgAFLAQAAT0VCUFMvY29udGVudC5vcGZQSwECFAMUAAAAAAA1nnVdFnMA/E0AAABNAAAADQAAAAAAAAAAAAAAgAEGAwAA"
        "T0VCUFMvdC54aHRtbFBLBQYAAAAABAAEAPQAAAB+AwAAAAA="
    ),
    "s.gif": (
        "R0lGODdheABQAIAAAAAAAAAAACwAAAAAeABQAEAInwABCBxIsKDBgwgTKlzIsKHDhxAjSpxIsaLFixgzatzIsaPHjyBDihxJsqTJ"
        "kyhTqlzJsqXLlzBjypxJs6bNmzhz6tzJs6fPn0CDCh1KtKjRo0iTKl3KtKnTp1CjSp1KtarVq1izat3KtavXr2DDih1LtqzZs2jT"
        "ql3Ltq3bt3Djyp1Lt67du3jz6t3Lt6/fv4ADCx5MuLDhw4gTK04YEAA7"
    ),
    "s.html": (
        "PCFkb2N0eXBlIGh0bWw+PGh0bWw+PGJvZHk+PGgxPmNhcnJpZXI8L2gxPjwvYm9keT48L2h0bWw+"
    ),
    "s.ico": (
        "AAABAAMAEBAAAAAAIABWAAAANgAAABgYAAAAACAAYQAAAIwAAAAgIAAAAAAgAGwAAADtAAAAiVBORw0KGgoAAAANSUhEUgAAABAA"
        "AAAQCAYAAAAf8/9hAAAAHUlEQVR4nGM0vrjgPwMFgIkSzaMGjBowasBgMgAA9CUCwwkk/OYAAAAASUVORK5CYIKJUE5HDQoaCgAA"
        "AA1JSERSAAAAGAAAABgIBgAAAOB3PfgAAAAoSURBVHicYzS+uOA/Aw0BEy0NH7Vg1IJRC0YtGLVg1IJRC0YtoB4AANdXAtOk3+0T"
        "AAAAAElFTkSuQmCCiVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0AAAAM0lEQVR4nO3OQQEAMAjEsGOWZniWUDRk8EkN"
        "NHX7/Sx2NucAAAAAAAAAAAAAAAAAAABJMpNjAuMWeGEtAAAAAElFTkSuQmCC"
    ),
    "s.jpg": (
        "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAYEBQYFBAYGBQYHBwYIChAKCgkJChQODwwQFxQYGBcUFhYaHSUfGhsjHBYWICwgIyYn"
        "KSopGR8tMC0oMCUoKSj/2wBDAQcHBwoIChMKChMoGhYaKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgo"
        "KCgoKCgoKCj/wAARCACgAPADASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUF"
        "BAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVW"
        "V1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi"
        "4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAEC"
        "AxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVm"
        "Z2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq"
        "8vP09fb3+Pn6/9oADAMBAAIRAxEAPwDy+iiimfOBRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFF"
        "FFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFAB"
        "RRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQ"
        "AUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUU"
        "UAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFF"
        "FFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFAB"
        "RRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQ"
        "AUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUU"
        "UAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAf/2Q=="
    ),
    "s.js": (
        "Y29uc29sZS5sb2coImNhcnJpZXIiKTsK"
    ),
    "s.log": (
        "MjAyNi0wMS0wMSBjYXJyaWVyCg=="
    ),
    "s.mp3": (
        "SUQzBAAAAAAAIlRTU0UAAAAOAAADTGF2ZjYxLjcuMTAzAAAAAAAAAAAAAAD/+0DAAAAAAAAAAAAAAAAAAAAAAABYaW5nAAAADwAA"
        "ACgAABKyACUlLCwyMjI3Nz09PUJCSEhITU1TU1NZWV5eXmRkaWlpb290dHR6eoCAgIWFi4uLkJCWlpabm6GhoaamrKyssrK3t7e9"
        "vcLCwsjIzc3N09PZ2dne3uTk5Onp7+/v9PT6+vr//wAAAABMYXZjNjEuMTkAAAAAAAAAAAAAAAAkBXwAAAAAAAASssiIbVAAAAAA"
        "AP/7oMQAAANoE1n0YAAoygirfzJQAAAAAyNmjgAAAALTYgAAAACEPDw8/AAABGvDw8jCYhwBwBgBgDAAAAAAAABCceqpUPNmiiJw"
        "TgrQFGGL4SR7Emdf/+AoA+HTG/EhKd6gaZAL3AAAAAAAOgmaB4Y1GFhCMWNMMwHTfg6DkcbAFUxBTUUzLjEwMFVVVVVVVVVVVVVV"
        "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVXEDNAAAAAAAHrNomYcjryGA4CELQzCPAlETEFNRTMuMTAwqqqqqqqqqqqqqqqq"
        "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq8G/QAAAAAAAkgtF0LFQKlr8F7dKoaYrE8A+Q46pMQU1FMy4xMDCqqqqq"
        "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqquAv7QAAAAAAXASFUI4HzBeO5GwaBiFCHY+wH0xBTUUz"
        "LjEwMFVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV1A3QAAAAAAA+LPgUDsJHg/AHgAkAYYBt"
        "AolVTEFNRTMuMTAwVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVfBO0AAAAAAAJQK4qE2DGv/7"
        "IMTTgcJYFW3cwAAoKgIt+MUkRd4N+6Vg1xUGkgoRwVVMQU1FMy4xMDBVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV"
        "VVVVVVVVVVVVVVVV4D7dAAAAAABIB4shQggTwE6QbgOE8JwcgwbAFUxBTUUzLjEwMFVVVVX/+xDE4oHB9BFvx6kiKCUCLdCVJAZV"
        "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV1AzQAAAAAAAlE2AHDkWexDQHdAUhaFcNYlaxTEFNRTMu"
        "MTAwVVVVVf/7EMTkgcIQE3PGNSBgLwJueMWgDVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVXgXwAA"
        "AAAAACERRCDOSUvCO7SqF2KwD1BtSY5MQU1FMy4xMDBVVVVV//sQxOOBwiATccSpgGgngi3QlSQPVVVVVVVVVVVVVVVVVVVVVVVV"
        "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV4C7dAAAAAABMFIYhvBNBMdxBuA8MQMh2DZIHqkxBTUUzLjEwMKqqqqr/+xDE44HCCBFv"
        "xikiKCgCLfhlJAyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqr3D+AAAAAAAD4ffA4DY3NH76AbYCoA"
        "sMA2g0Z2TEFNRTMuMTAwqqqqqv/7EMTkAcHsE3PGLMBgMIJueMWkDaqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
        "qqqqqqqqquBNAAAAAAAAJQFYOEOqroPBPdpKFuKgKQjC8BNMQU1FMy4xMDBVVVVV//sQxOQBwhQTccS1IGgqgi34lSQNVVVVVVVV"
        "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV4D7dAAAAAABIF4ZBBBBHAToBlgwCcMgggwTgCkxBTUUzLjEwMKqq"
        "qqr/+xDE44HCCBVvxKkiICoCbjiVJAyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqr2D+AAAAAAACUJ"
        "YEwZGBu5TQDLAEQBQzCGJWsqTEFNRTMuMTAwqqqqqv/7EMTjgcHYEXfEnWAgMQJueMWkDaqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
        "qqqqqqqqqqqqqqqqqqqqqqqqqqrQPwAAAAAAAEIigqCMKovCd0D9KKCMmMjXIPpMQU1FMy4xMDCqqqqq//sQxOQBwgwTccSpIGgr"
        "Ai34lSQNqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq8C3MAAAAAABckwg6G8BkLHeAboNgYhUGxOgb"
        "nUxBTUUzLjEwMFVVVVX/+xDE5AHCHBVzxh2CICuCbbiVJAxVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV"
        "VVX2D+AAAAAAACYI6BINjM0fvYhtgSAMDARRcpbVTEFNRTMuMTAwVVVVVf/7EMTkAcH8EW/GKeAgMAJueLYkRVVVVVVVVVVVVVVV"
        "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVXgLwAAAAAAACUEsMA2gCQ+D7oH8UMEQArOJiFMQU1FMy4xMDBVVVVV//sQ"
        "xOQBwgwTccSpIGgsAi14lSQNVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV4E/dAAAAAAAoD4MAcgEI"
        "4CdAMzIBeGQaRIjYA0xBTUUzLjEwMFVVVVX/+xDE5AHCEBVzxJ2CICsCbXiVJAxVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV"
        "VVVVVVVVVVVVVVVVVVX2DtAAAAAAAD0b8AoGRgrALANsEIaibijCE2YVTEFNRTMuMTAwVVVVVf/7EMTjgcHYEXXEnSBgLwIuOPU8"
        "BVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVXAPwAAAAAAACINDMredL7wbtA/SZQRhThdgHpMQU1F"
        "My4xMDCqqqqq//sQxOQBwhQTb8eowGgsAq44k6QMqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqrwXt0A"
        "AAAAAEoWQZKfCneXHcBfvTCkSQ3gbJJhlUxBTUUzLjEwMFVVVVX/+xDE5AHCFBVzxJ2CICqCLXhlMA1VVVVVVVVVVVVVVVVVVVVV"
        "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVdQM0AAAAAAAeNPCUOwuYe+EGaBIJhMDsecXTEFNRTMuMTAwVVVVVf/7EMTjgcHs"
        "EXHGKSBgLYIuOPUkBVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVWwHgAAAAAAACQLBwIoGiXwbtA/"
        "iYwREmyppZFMQU1FMy4xMDBVVVVV//sQxOQBwhgTc8QpIGgtAm24lSQNVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV"
        "VVVVVVVVVfBf3QAAAAAAOgvxUDEgIRwE8Bd2qAPFkKEDArQAakxBTUUzLjEwMKqqqqr/+xDE5AHCCBFxxh2CKCwCLTiWsA2qqqqq"
        "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq0wzAAAAAAAB034Og5HGwDEDdB6zaJmHIRPkKTEFNRTMuMTAw"
        "qqqqqv/7EMTjgcHgEXHDKeAgLoIuOPUwBaqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqwHAA"
        "ACELQzCPAlF4N+gSQWi6FioFS11MQU1FMy4xMDBVVVVV//sQxOSBwhwTc8Yp4CguAm54lSQNVVVVVVVVVVVVVVVVVVVVVVVVVVVV"
        "VVVVVVVVVVVVVVVVVVVVVVVVVVXwXt0AAAAAACqGmKxPAPkOO4C/tXASFUI4HzBeOUxBTUUzLjEwMFVVVVX/+xDE4wHB/BVvxikC"
        "ICiCLfhlJA1VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV5HwAADQMQoQ7F5YD9QO0D4s+BQOx"
        "kiD1TEFNRTMuMTAwVVVVVf/7EMTjgcHgEW3DKSBgLwIuOPU8BVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV"
        "VVVVVVVVwB8AAAAAAAAkAYYBtA0e+CdoEoFcVCbBjWVMQU1FMy4xMDBVVVVV//sQxOUBwiQTc8YtIGgxAm34lqQNVVVVVVVVVVVV"
        "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVXwb90AAAAAACsGuKg0kFCOCvAfbqQDxZChBAngJUxBTUUzLjEwMFVVVVX/"
        "+xDE44HB8BFvxikiKCwCLfj1JEVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVXSDcAAAAAAAHCeE4OQ"
        "YNgGoHaBKJsAOHI2N3KKTEFNRTMuMTAwqqqqqv/7EMThgcFkEW6EqSAwLgJueMakDKqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
        "qqqqqqqqqqqqqqqqqqqqqqqq0B3QAAAAAAAUhaFcNYlazgXwAhEUQgzklKpMQU1FMy4xMDCqqqqq//sQxOSBwhgTc8YtAGgwAm44"
        "lTANqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqrwju0AAAAAACqF2KwD1BtSY7gLt1MFIYhvBNBMdUxB"
        "TUUzLjEwMFVVVVX/+xDE4gHBiBFuhKmAeC0CLfjFMEVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVXi"
        "DcAAAAAAAHhiBkOwbJA/3D+A+H3wOA2NzR+6TEFNRTMuMTAwqqqqqv/7EMTjAcHkEW/DKYBgKYJueMWYDKqqqqqqqqqqqqqqqqqq"
        "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqrQDbAAAAAAABUAWGAbQaM7wJoASgKwcIdVXQZMQU1FMy4xMDCqqqqq//sQxOSB"
        "wiQTc8YtIGgugm44lqQNqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqrgnu0AAAAAACULcVAUhGF4CeA+"
        "3UgXhkEEEEcBNUxBTUUzLjEwMFVVVVX/+xDE5AHB9BFvxKkgaC8CrfiVMESRCMwAAAAAADxJodDCg6UcAIGWdhFA0AwAgCAAAAAA"
        "AAIFGMWFggF0ZsgGPMQTBXj+KCRL/UxQ3h6vhUZm8SBsQ5cB/HIVTEFNRTMuMTAwVVVVVf/7EMTjAcHwE3HEqSBgJwIu+JOsBFVV"
        "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVMQU1FMy4x"
        "MDBVVVVV//sQxOSBwigTc8YtIGgtgm44lSQNVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV"
        "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVX/+xDE5AHB+BFvxKkgaC+CrnjDsERVVVVVVVVVVVVVVVVVVVVVVVVV"
        "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVf/7EMTjgcH8E23E"
        "qSBgK4It+MU8BFVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV"
        "VVVVVVVVVVVVVVVVVVVVVVVV//sQxOSBwiATc8WxIigtgm44lSQNVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV"
        "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVX/+xDE+QACHBFt1MAAKNGHrP8ycEBVVVVVVVVV"
        "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV"
        "Vf/7EMTWA8AAAf4cAAAgAAA0gAAABFVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV"
        "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV"
    ),
    "s.mp4": (
        "AAAAIGZ0eXBpc29tAAACAGlzb21pc28yYXZjMW1wNDEAAAAIZnJlZQAACXVtZGF0AAACrgYF//+q3EXpvebZSLeWLNgg2SPu73gy"
        "NjQgLSBjb3JlIDE2NCByMzEwOCAzMWUxOWY5IC0gSC4yNjQvTVBFRy00IEFWQyBjb2RlYyAtIENvcHlsZWZ0IDIwMDMtMjAyMyAt"
        "IGh0dHA6Ly93d3cudmlkZW9sYW4ub3JnL3gyNjQuaHRtbCAtIG9wdGlvbnM6IGNhYmFjPTEgcmVmPTMgZGVibG9jaz0xOjA6MCBh"
        "bmFseXNlPTB4MzoweDExMyBtZT1oZXggc3VibWU9NyBwc3k9MSBwc3lfcmQ9MS4wMDowLjAwIG1peGVkX3JlZj0xIG1lX3Jhbmdl"
        "PTE2IGNocm9tYV9tZT0xIHRyZWxsaXM9MSA4eDhkY3Q9MSBjcW09MCBkZWFkem9uZT0yMSwxMSBmYXN0X3Bza2lwPTEgY2hyb21h"
        "X3FwX29mZnNldD0tMiB0aHJlYWRzPTQgbG9va2FoZWFkX3RocmVhZHM9MSBzbGljZWRfdGhyZWFkcz0wIG5yPTAgZGVjaW1hdGU9"
        "MSBpbnRlcmxhY2VkPTAgYmx1cmF5X2NvbXBhdD0wIGNvbnN0cmFpbmVkX2ludHJhPTAgYmZyYW1lcz0zIGJfcHlyYW1pZD0yIGJf"
        "YWRhcHQ9MSBiX2JpYXM9MCBkaXJlY3Q9MSB3ZWlnaHRiPTEgb3Blbl9nb3A9MCB3ZWlnaHRwPTIga2V5aW50PTI1MCBrZXlpbnRf"
        "bWluPTEwIHNjZW5lY3V0PTQwIGludHJhX3JlZnJlc2g9MCByY19sb29rYWhlYWQ9NDAgcmM9Y3JmIG1idHJlZT0xIGNyZj00MC4w"
        "IHFjb21wPTAuNjAgcXBtaW49MCBxcG1heD02OSBxcHN0ZXA9NCBpcF9yYXRpbz0xLjQwIGFxPTE6MS4wMACAAAADuGWIhAA///7K"
        "T4FLnIjw82AKkLPmJu/FCrv5Z+2uqSeYaGPh3Q+/vz9q6k1MoxNRkcP9LxpGYQIz7dSk24fEAVdxPfeffYqQFBh74UQTnAeUDz2r"
        "Vx688UiFN3mf98uQ9cP26a/CGt85aY7apyp2hAYz+6z5niXY2yEdrRlMwL215rMoB/Ei0Fs3upMTdjPY7dcJ7ky+DhwOaeheDMlq"
        "X7yKHPGDRxNiYviF4HOlPl2NWM7p0QMa4M69iF5uEXhyAGmbJ7OvTKh6czUeo61zlJalGH5U3hyXedVei4tD6JrG+CL0T1B2AKCp"
        "oKY/MY/nskG02fTMBG172n8rM4GGv+GoXc84ssNLQPzPgRJ63gHRXeVeDo1uGB7A5IX/OM52P+hyU4VdmOauNPfsHVyzeFXN+/fh"
        "40nVYxsrWH6N66Ey32FrwE9zBAbEV6PSHUTCrQjucIsdoUMRNJXbqbtGLc2r5kA4U1bNrmYOeTz/8siVV58oNLxvwfD2ovaR38Dn"
        "uWGt1iaAQGUXzpGLIUd7qzPg0F/4+ytJf7KRwQGVEHO3Xj/J+5GUx9tGxbYnGef+YSoaByUYYqbQJNc9dkiVVESk0zCOJkN4vuRb"
        "sr5jQihE82927ZiIGdI8iJ324q4c4BPljCzNbeFdJ75HFg81dx6krGMOBIkbeqMNmYop8emKicmXT/0MbhNHULLWGELsH52dOpyR"
        "5QbVOtCT8oMrPXVVtznM7pWIwgzTZHDdRzc4pRCzZXw21Inp3N6jFKNYdJPvY17poiBYCpzZ6aJDCC7zorDmPHJc1fG54XycvJ9c"
        "i0S7vZjoXkmUZKLivMQRseTUK37thTXR6MAlpOFMEQ0c0+97L11AEZyf+mRsOAYEQZrx4PLUm2iiRlwHR+IPjAI28b2DZeNHhaph"
        "9mei53zuAjs0/3QXJUC5VYPKvnjGjtE2zzyhE4x88umXjApg0dQcg2rDn7Bvrp8fKV20psf462P+7EZdieK9XMFvcjVu1phSs5JB"
        "nL+j9mPW2fn5Qk5dMVbA6uSIP2GOI6U/ovuSEZsAifjbxj/zsN7miWGQNvw2e1JuadunnemPmgV5CsBuY4z/v8GP+7YHN0MJ07/i"
        "WcTUx7fn5Qj365BXlRtWdMUknjCa9949R4mqUoX/ov0t0BJEUL0tR58monsiTZwm5Z7jRyOmeF0t7c40OhoiZT3VOO/fvVyohxw0"
        "uFKJEWXcH848kN9CJ+NQJWGXbORy0CgsYbkC0Phwh9OjyORCplDYzNCvWXcAAABLQZohbEP/njR1FQSOspbcHA64AbjMVZCVta9R"
        "WTHJARnQ4X3X2BL/A7i2iPlWidalXdosCP1pwDdsM+TLWo1oSbgepwXMc8nWTF7AAAAAXUGaQjwhkymEEP+azBJ3vOlWimES5gA8"
        "0EqjQAjBzB7ax2kjwDrKOckZQfpqW978ETJjVjaSLQKhwcxb6dF+pzzC9+oHExnCV15fsooo9Xjpt4oKZDmCeHC95+RiYQAAAH5B"
        "mmRJ4Q8mUwU8P/8AC+JwuIQATYGHbYnxNPXavLVSk1fIGgj1x34scKo21vd7vm0jB8uwdD6y9wSX6qTF9nIGk8PZ93Y79hyKwOCw"
        "gL5Tr3AZrt18uprbYUPXUIbJ2MrrD2IqkNuy+W/awLr+OKp3dx4CxGRc/Yfc4JnvRq4AAAAOAZ6DakN/HAwMOImtYxEAAABZQZqF"
        "SeEPJlMCH/8ADpulptSZcereGgBJ36kQLolhcbGi6euol/QkZqvFBNkU2eK617WCpiSANxl9vdOPB6dzIWOpdkuMImCl+rC5Ybm1"
        "VrM+rR76UUdapYEAAABCQZqmSeEPJlMCH/8AC6NkgANa6exgy8UOlF5E+qAXu8TRpl89R7gl9pkR8WAf+Ltp7LDFcGSi0f9ESTI4"
        "OBahT4NfAAAAY0Gax0nhDyZTAh//AA6bpaW9nmADh0q9cUi8FHxaYptvpxapj0xXcv2yDfwJRjsz7U3jArBGKmwFl1jPvkvw36Tb"
        "gSRDArqzqcdpeIKBeCZq95E2IieS5o1HluyOe3DN//NW4QAAAFVBmuhJ4Q8mUwId/wAb6L5Ua3oAP3zajmQkIvBtcO1PViDoQDHR"
        "gc8AKFmnnTvQuPluPBwRSxP0Y0j9rjfz648gAikSHeA3Ca2Kgx8Tw+otvmFQJL0sAAAAVEGbCUnhDyZTAhv/ADQxhZeRO4ATSMq4"
        "lJ/Y4X3KzrlaqKySxRJYl1v1hF7BzNP1iJdb+QjP7DCxDrlshd7wPHii8aPuDWSwQHyKcwR+RrIG8kVOmAAAA4Jtb292AAAAbG12"
        "aGQAAAAAAAAAAAAAAAAAAAPoAAAD6AABAAABAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAEAAAAAA"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAACrXRyYWsAAABcdGtoZAAAAAMAAAAAAAAAAAAAAAEAAAAAAAAD6AAAAAAAAAAA"
        "AAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAEAAAAAAoAAAAHgAAAAAACRlZHRzAAAAHGVsc3QAAAAAAAAA"
        "AQAAA+gAAAgAAAEAAAAAAiVtZGlhAAAAIG1kaGQAAAAAAAAAAAAAAAAAACgAAAAoAFXEAAAAAAAtaGRscgAAAAAAAAAAdmlkZQAA"
        "AAAAAAAAAAAAAFZpZGVvSGFuZGxlcgAAAAHQbWluZgAAABR2bWhkAAAAAQAAAAAAAAAAAAAAJGRpbmYAAAAcZHJlZgAAAAAAAAAB"
        "AAAADHVybCAAAAABAAABkHN0YmwAAADAc3RzZAAAAAAAAAABAAAAsGF2YzEAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAoAB4AEgA"
        "AABIAAAAAAAAAAEVTGF2YzYxLjE5LjEwMSBsaWJ4MjY0AAAAAAAAAAAAAAAY//8AAAA2YXZjQwFkAAr/4QAZZ2QACqzZQoR+XARA"
        "AAADAEAAAAUDxIllgAEABmjr4OSyLP34+AAAAAAQcGFzcAAAAAEAAAABAAAAFGJ0cnQAAAAAAABLaAAAAAAAAAAYc3R0cwAAAAAA"
        "AAABAAAACgAABAAAAAAUc3RzcwAAAAAAAAABAAAAAQAAADBjdHRzAAAAAAAAAAQAAAADAAAIAAAAAAEAAAwAAAAAAQAABAAAAAAF"
        "AAAIAAAAABxzdHNjAAAAAAAAAAEAAAABAAAACgAAAAEAAAA8c3RzegAAAAAAAAAAAAAACgAABm4AAABPAAAAYQAAAIIAAAASAAAA"
        "XQAAAEYAAABnAAAAWQAAAFgAAAAUc3RjbwAAAAAAAAABAAAAMAAAAGF1ZHRhAAAAWW1ldGEAAAAAAAAAIWhkbHIAAAAAAAAAAG1k"
        "aXJhcHBsAAAAAAAAAAAAAAAALGlsc3QAAAAkqXRvbwAAABxkYXRhAAAAAQAAAABMYXZmNjEuNy4xMDM="
    ),
    "s.pdf": (
        "JVBERi0xLjQKJcfsj6IKJSVJbnZvY2F0aW9uOiBwYXRoL2dzIC1QLSAtZFNBRkVSIC1kQ29tcGF0aWJpbGl0eUxldmVsPTEuNCAt"
        "ZFdyaXRlWFJlZlN0bT1mYWxzZSAtZFdyaXRlT2JqU3Rtcz1mYWxzZSAtcSAtUC0gLWROT1BBVVNFIC1kQkFUQ0ggLXNERVZJQ0U9"
        "cGRmd3JpdGUgLXNzdGRvdXQ9PyAtc091dHB1dEZpbGU9PyAtUC0gLWRTQUZFUiAtZENvbXBhdGliaWxpdHlMZXZlbD0xLjQgLWRX"
        "cml0ZVhSZWZTdG09ZmFsc2UgLWRXcml0ZU9ialN0bXM9ZmFsc2UgPwo1IDAgb2JqCjw8L0xlbmd0aCA2IDAgUi9GaWx0ZXIgL0Zs"
        "YXRlRGVjb2RlPj4Kc3RyZWFtCnicK1Qw0DNUMABBKJ2cy2WgkM5VyGUIFlWAUsm5Ck4hXPpB5gpGBgohaVwQxYYK5kYK5gZAkVwu"
        "jeDK4pLUXIXSgpTEklSFgpzE5NSM/JyU1CLNkCwu1xCuQCAEAD4JGsBlbmRzdHJlYW0KZW5kb2JqCjYgMCBvYmoKOTcKZW5kb2Jq"
        "CjQgMCBvYmoKPDwvVHlwZS9QYWdlL01lZGlhQm94IFswIDAgNjEyIDc5Ml0KL1JvdGF0ZSAwL1BhcmVudCAzIDAgUgovUmVzb3Vy"
        "Y2VzPDwvUHJvY1NldFsvUERGIC9UZXh0XQovRm9udCA4IDAgUgo+PgovQ29udGVudHMgNSAwIFIKPj4KZW5kb2JqCjMgMCBvYmoK"
        "PDwgL1R5cGUgL1BhZ2VzIC9LaWRzIFsKNCAwIFIKXSAvQ291bnQgMQo+PgplbmRvYmoKMSAwIG9iago8PC9UeXBlIC9DYXRhbG9n"
        "IC9QYWdlcyAzIDAgUgovTWV0YWRhdGEgMTAgMCBSCj4+CmVuZG9iago4IDAgb2JqCjw8L1I3CjcgMCBSPj4KZW5kb2JqCjkgMCBv"
        "YmoKPDwvRmlsdGVyL0ZsYXRlRGVjb2RlL0xlbmd0aCAyNTg+PnN0cmVhbQp4nF2RMW7DMAxFd51CN7DsxmYMGFzSJUODou0FHIkK"
        "NEQWFGfI7UvSSYcOn8AzSeCZag7H92NOq20+6+K/abUx5VDpttyrJ3umS8qm7WxIfn2SVn+di2kOH3P5eRSyPEBx49N8peZr1A/t"
        "tuKXQLcye6pzvpCZnMMpRjSUw79WO2wb5/gc7XhU4hxXM/VvqHGOq5mGFjXOcWXkzqDdQbs71DDuBHvUMPaCe9Qw7gU9ahi9YEAN"
        "YxCMqGFk7wnYCNQKxAo61DB2gqwAqgGiAawAqgGiAawAqgGiASNqGEe9yOvX5Thy5NdNrb/XSnnVl9BLy4lTpr/HKkuRLcsxv67A"
        "gvwKZW5kc3RyZWFtCmVuZG9iago3IDAgb2JqCjw8L0Jhc2VGb250L0NvdXJpZXIvVG9Vbmljb2RlIDkgMCBSL1R5cGUvRm9udAov"
        "U3VidHlwZS9UeXBlMT4+CmVuZG9iagoxMCAwIG9iago8PC9UeXBlL01ldGFkYXRhCi9TdWJ0eXBlL1hNTC9MZW5ndGggMTQ1Mz4+"
        "c3RyZWFtCjw/eHBhY2tldCBiZWdpbj0n77u/JyBpZD0nVzVNME1wQ2VoaUh6cmVTek5UY3prYzlkJz8+Cjw/YWRvYmUteGFwLWZp"
        "bHRlcnMgZXNjPSJDUkxGIj8+Cjx4OnhtcG1ldGEgeG1sbnM6eD0nYWRvYmU6bnM6bWV0YS8nIHg6eG1wdGs9J1hNUCB0b29sa2l0"
        "IDIuOS4xLTEzLCBmcmFtZXdvcmsgMS42Jz4KPHJkZjpSREYgeG1sbnM6cmRmPSdodHRwOi8vd3d3LnczLm9yZy8xOTk5LzAyLzIy"
        "LXJkZi1zeW50YXgtbnMjJyB4bWxuczppWD0naHR0cDovL25zLmFkb2JlLmNvbS9pWC8xLjAvJz4KPHJkZjpEZXNjcmlwdGlvbiBy"
        "ZGY6YWJvdXQ9IiIgeG1sbnM6cGRmPSdodHRwOi8vbnMuYWRvYmUuY29tL3BkZi8xLjMvJyBwZGY6UHJvZHVjZXI9J0dQTCBHaG9z"
        "dHNjcmlwdCAxMC4wNS4xJy8+CjxyZGY6RGVzY3JpcHRpb24gcmRmOmFib3V0PSIiIHhtbG5zOnhtcD0naHR0cDovL25zLmFkb2Jl"
        "LmNvbS94YXAvMS4wLyc+PHhtcDpNb2RpZnlEYXRlPjIwMjYtMTEtMjFUMTk6MDc6MDgrMDc6MDA8L3htcDpNb2RpZnlEYXRlPgo8"
        "eG1wOkNyZWF0ZURhdGU+MjAyNi0xMS0yMVQxOTowNzowOCswNzowMDwveG1wOkNyZWF0ZURhdGU+Cjx4bXA6TWV0YWRhdGFEYXRl"
        "PjIwMjYtMTEtMjFUMTk6MDc6MDgrMDc6MDA8L3htcDpNZXRhZGF0YURhdGU+Cjx4bXA6Q3JlYXRvclRvb2w+VW5rbm93bkFwcGxp"
        "Y2F0aW9uPC94bXA6Q3JlYXRvclRvb2w+PC9yZGY6RGVzY3JpcHRpb24+CjxyZGY6RGVzY3JpcHRpb24gcmRmOmFib3V0PSIiIHht"
        "bG5zOnhtcE1NPSdodHRwOi8vbnMuYWRvYmUuY29tL3hhcC8xLjAvbW0vJyB4bXBNTTpEb2N1bWVudElEPSd1dWlkOjlmZDE2ZDc0"
        "LTFkYzAtMTFmZC0wMDAwLWJjZWUxZGM0YjliYScvPgo8cmRmOkRlc2NyaXB0aW9uIHJkZjphYm91dD0iIiB4bWxuczp4bXBNTT0n"
        "aHR0cDovL25zLmFkb2JlLmNvbS94YXAvMS4wL21tLycgeG1wTU06UmVuZGl0aW9uQ2xhc3M9J2RlZmF1bHQnLz4KPHJkZjpEZXNj"
        "cmlwdGlvbiByZGY6YWJvdXQ9IiIgeG1sbnM6eG1wTU09J2h0dHA6Ly9ucy5hZG9iZS5jb20veGFwLzEuMC9tbS8nIHhtcE1NOlZl"
        "cnNpb25JRD0nMScvPgo8cmRmOkRlc2NyaXB0aW9uIHJkZjphYm91dD0iIiB4bWxuczpkYz0naHR0cDovL3B1cmwub3JnL2RjL2Vs"
        "ZW1lbnRzLzEuMS8nIGRjOmZvcm1hdD0nYXBwbGljYXRpb24vcGRmJz48ZGM6dGl0bGU+PHJkZjpBbHQ+PHJkZjpsaSB4bWw6bGFu"
        "Zz0neC1kZWZhdWx0Jz5VbnRpdGxlZDwvcmRmOmxpPjwvcmRmOkFsdD48L2RjOnRpdGxlPjwvcmRmOkRlc2NyaXB0aW9uPgo8L3Jk"
        "ZjpSREY+CjwveDp4bXBtZXRhPgogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg"
        "ICAgICAgICAgICAgICAgICAKICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg"
        "ICAgICAgICAgICAgICAgCjw/eHBhY2tldCBlbmQ9J3cnPz4KZW5kc3RyZWFtCmVuZG9iagoyIDAgb2JqCjw8L1Byb2R1Y2VyKEdQ"
        "TCBHaG9zdHNjcmlwdCAxMC4wNS4xKQovQ3JlYXRpb25EYXRlKEQ6MjAyNjExMjExOTA3MDgrMDcnMDAnKQovTW9kRGF0ZShEOjIw"
        "MjYxMTIxMTkwNzA4KzA3JzAwJyk+PmVuZG9iagp4cmVmCjAgMTEKMDAwMDAwMDAwMCA2NTUzNSBmIAowMDAwMDAwNjUxIDAwMDAw"
        "IG4gCjAwMDAwMDI2NzggMDAwMDAgbiAKMDAwMDAwMDU5MiAwMDAwMCBuIAowMDAwMDAwNDUxIDAwMDAwIG4gCjAwMDAwMDAyNjYg"
        "MDAwMDAgbiAKMDAwMDAwMDQzMyAwMDAwMCBuIAowMDAwMDAxMDcwIDAwMDAwIG4gCjAwMDAwMDA3MTYgMDAwMDAgbiAKMDAwMDAw"
        "MDc0NSAwMDAwMCBuIAowMDAwMDAxMTQ4IDAwMDAwIG4gCnRyYWlsZXIKPDwgL1NpemUgMTEgL1Jvb3QgMSAwIFIgL0luZm8gMiAw"
        "IFIKL0lEIFs8MzVBMjEwMTg5NTgzREU4MTdERDNDQ0FBM0NEQ0QyOUM+PDM1QTIxMDE4OTU4M0RFODE3REQzQ0NBQTNDRENEMjlD"
        "Pl0KPj4Kc3RhcnR4cmVmCjI4MDQKJSVFT0YK"
    ),
    "s.png": (
        "iVBORw0KGgoAAAANSUhEUgAAAPAAAACgCAIAAAC9uXYyAAABx0lEQVR4nO3SQQ3AIADAwDEVKEIE/oVggoSkuVPQR8fc64OK/3UA"
        "3GRoUgxNiqFJMTQphibF0KQYmhRDk2JoUgxNiqFJMTQphibF0KQYmhRDk2JoUgxNiqFJMTQphibF0KQYmhRDk2JoUgxNiqFJMTQp"
        "hibF0KQYmhRDk2JoUgxNiqFJMTQphibF0KQYmhRDk2JoUgxNiqFJMTQphibF0KQYmhRDk2JoUgxNiqFJMTQphibF0KQYmhRDk2Jo"
        "UgxNiqFJMTQphibF0KQYmhRDk2JoUgxNiqFJMTQphibF0KQYmhRDk2JoUgxNiqFJMTQphibF0KQYmhRDk2JoUgxNiqFJMTQphibF"
        "0KQYmhRDk2JoUgxNiqFJMTQphibF0KQYmhRDk2JoUgxNiqFJMTQphibF0KQYmhRDk2JoUgxNiqFJMTQphibF0KQYmhRDk2JoUgxN"
        "iqFJMTQphibF0KQYmhRDk2JoUgxNiqFJMTQphibF0KQYmhRDk2JoUgxNiqFJMTQphibF0KQYmhRDk2JoUgxNiqFJMTQphibF0KQY"
        "mhRDk2JoUgxNiqFJMTQphibF0KQYmhRDk2JoUgxNiqFJMTQphibF0KQca5MB+PmQ15kAAAAASUVORK5CYII="
    ),
    "s.txt": (
        "Y2Fycmllcgo="
    ),
    "s.webp": (
        "UklGRoIAAABXRUJQVlA4IHYAAABQCwCdASrwAKAAPm02mUmkIyKhIEgAgA2JaW7hdrEbQBaW5a9FXCDIIaqk122i4QZBDVUmu20X"
        "CDIIaqk122i4QZBDVUmu20XCDIIaqk122i4QZBDVUmu20XCDIIaqk122aAAA/v971f//sX7A/iWNAAAAAAAA"
    ),
    "s.zip": (
        "UEsDBBQAAAAAADWedV2GphA2BQAAAAUAAAAJAAAAaGVsbG8udHh0aGVsbG9QSwECFAMUAAAAAAA1nnVdhqYQNgUAAAAFAAAACQAA"
        "AAAAAAAAAAAAgAEAAAAAaGVsbG8udHh0UEsFBgAAAAABAAEANwAAACwAAAAAAA=="
    ),}

TEXTUAL = {"txt", "csv", "log", "html", "htm", "js"}

MINIMAL_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" width="200" height="120">'
    '<rect width="200" height="120" fill="#123c33"/>'
    '<text x="20" y="66" font-family="sans-serif" font-size="18" fill="#33d1a0">carrier</text>'
    "</svg>"
)


_docx_cache: bytes | None = None


def _ftyp_bytes(brand: bytes) -> bytes:
    """Minimal ISO-BMFF header: size + 'ftyp' + brand + minor + compatible."""
    body = b"ftyp" + brand + b"\x00\x00\x00\x00" + brand + b"mif1"
    return len(body).to_bytes(4, "big") + body


def _tiff_bytes() -> bytes:
    # Little-endian header, one empty IFD (0 entries, no next IFD).
    return b"II*\x00" + (8).to_bytes(4, "little") + b"\x00\x00" + b"\x00\x00\x00\x00"


_ooxml_cache: dict = {}


def _ooxml_bytes(kind: str) -> bytes:
    """Minimal xlsx/pptx package: content types, root rels, one main part."""
    import io
    import zipfile

    if kind in _ooxml_cache:
        return _ooxml_cache[kind]
    main = "xl/workbook.xml" if kind == "xlsx" else "ppt/presentation.xml"
    content_type = (
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"
        if kind == "xlsx"
        else "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"
    )
    body = (
        '<w:workbook xmlns:w="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        "<w:sheets/></w:workbook>"
        if kind == "xlsx"
        else '<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"/>'
    )
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            f'<Override PartName="/{main}" ContentType="{content_type}"/></Types>',
        )
        archive.writestr(
            "_rels/.rels",
            '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
            f'Target="{main}"/></Relationships>',
        )
        archive.writestr(main, body)
    _ooxml_cache[kind] = buffer.getvalue()
    return _ooxml_cache[kind]


def _docx_bytes() -> bytes:
    import io
    import zipfile

    global _docx_cache
    if _docx_cache is not None:
        return _docx_cache
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Override PartName="/word/document.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
            "</Types>",
        )
        archive.writestr(
            "_rels/.rels",
            '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
            'Target="word/document.xml"/></Relationships>',
        )
        archive.writestr(
            "word/document.xml",
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            "<w:body><w:p><w:r><w:t>carrier</w:t></w:r></w:p></w:body></w:document>",
        )
    _docx_cache = buffer.getvalue()
    return _docx_cache


def sample(ext: str, directory: str | None = None) -> str:
    """Write a fresh valid carrier for `ext` and return its path."""
    folder = directory or tempfile.mkdtemp(prefix="hackit-carrier-")
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, "carrier." + ext)
    if ext == "svg":
        data = MINIMAL_SVG.encode()
    elif ext == "docx":
        data = _docx_bytes()
    elif ext in ("xlsx", "pptx"):
        data = _ooxml_bytes(ext)
    elif ext == "tiff":
        data = _tiff_bytes()
    elif ext in ("heic", "m4a", "mov"):
        data = _ftyp_bytes(ext.encode())
    elif ext in (
        "aac", "flac", "wav", "ogg", "psd", "m4v", "3gp", "webm", "mkv", "avi", "mpg", "mpeg",
    ):
        if ext in ("m4v", "3gp"):
            data = _ftyp_bytes(ext.encode())
        elif ext in ("webm", "mkv"):
            data = b"\x1a\x45\xdf\xa3" + b"\x00" * 64
        elif ext == "avi":
            data = b"AVI " + b"\x00" * 64
        elif ext in ("mpg", "mpeg"):
            data = b"\x00\x00\x01\xb3" + b"\x00" * 64
        elif ext == "aac":
            data = b"\x00\x00\x00\x01" + b"\x00" * 32
        elif ext == "flac":
            data = b"fLaC" + b"\x00" * 32
        elif ext == "wav":
            data = b"RIFF" + b"\x00" * 36 + b"WAVE"
        elif ext == "ogg":
            data = b"OggS" + b"\x00" * 64
        elif ext == "psd":
            data = b"8BPS" + b"\x00" * 32
    else:
        alias = {"htm": "html", "jpeg": "jpg"}
        key = "s." + alias.get(ext, ext)
        data = base64.b64decode(SAMPLES[key])
    with open(path, "wb") as handle:
        handle.write(data)
    return path
