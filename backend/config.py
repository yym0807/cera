import os
import ssl
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

NMLAB_CA_PEM = """\
-----BEGIN CERTIFICATE-----
MIIDsDCCApigAwIBAgIUXTJ1DrSgQrFIBn25R2e+0MgxawcwDQYJKoZIhvcNAQEL
BQAwODELMAkGA1UEBhMCVFcxFTATBgNVBAoMDE5UVSBFRSBOTUxhYjESMBAGA1UE
AwwJbm1sYWItYXBpMB4XDTI2MTIwMjA4MTI1MFoXDTI3MTIwMjA4MTI1MFowODEL
MAkGA1UEBhMCVFcxFTATBgNVBAoMDE5UVSBFRSBOTUxhYjESMBAGA1UEAwwJbm1s
YWItYXBpMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArCKO5Zs8s1AV
Tv010to30u94fOYKLCUVfHy/VHYvhxFjq3/jluAsohLJ3rhKMoeggivHG/wrb2DW
6G3DnfHgMZK4QriwXL2Z0fUGK6vSsi50ZPFdypmcEetSLKkqndQPPk/tluOOAwc3
MnpNVC5nXkA2CO6wffRWiZYp98cUIbo/NKJRjXB4TimNJ/ozeKfwop1G0S/6FvrO
+mSbM4Y642rwZEVNT3eem7MSIe77BQFTRjBGUlJUoqJLuAGgnubyH1mOdLk5MCXY
WseDP8xrox9b0cz/HYhjzb0+yktDwhAfe4st4laI+xFRdtNcEo3yRIkraD0PpIGi
aaoK72u7YwIDAQABo4GxMIGuMB0GA1UdDgQWBBSdZwAUP5gORPyQvTGSW3J8Gqnb
nTAfBgNVHSMEGDAWgBSdZwAUP5gORPyQvTGSW3J8GqnbnTA5BgNVHREEMjAwhwSM
cMLigh1wMTk0LXBjMjI2LmVudG9tb2wubnR1LmVkdS50d4IJbm1sYWItYXBpMAwG
A1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgWgMBMGA1UdJQQMMAoGCCsGAQUFBwMB
MA0GCSqGSIb3DQEBCwUAA4IBAQAgUP23ONE9/x6f/3pcpYQNvKz8+au8/vIQr64T
TINbR6KfWsEigUs+niKvPEOiru9zrffHx7NX5e92rJ+aab+/VmDvnY2xuni2fJFT
hqTKHwbLDZ0SCilZ+dnH0gJeGfNHb8yDpFdxAFvA2BFDb4tQcp4bT1qTZqWY257o
tfNYkd/zIIdT9IpBDrf2EhLpc88Q7K6g5r3+q3CKKoFrRPBtk5trd49DzEeLu83H
n3RYHO9aEbp11mef7iSr+xgVoBIw7NRRJuRzq0AnF0UZWoi9eZrbF70d4ZEi3csA
1BE098ZwivjzgKd4jg6AeRyIIpzTF0XHC7kbs3OnY/nWAYMU
-----END CERTIFICATE-----
"""


class Settings:
    LLM_API_KEY: str = (
        os.getenv("NMLAB_API_KEY") or os.getenv("LLM_API_KEY") or ""
    ).strip()
    LLM_BASE_URL: str = os.getenv(
        "LLM_BASE_URL",
        "https://140.112.194.226:47231/436347b726af41d9dbf86e7fa9831b85/v1",
    ).strip()
    LLM_MODEL: str = os.getenv("LLM_MODEL", "qwen3.6:35b-a3b").strip()
    LLM_TIMEOUT_SECONDS: float = float(os.getenv("LLM_TIMEOUT_SECONDS", "120"))

    BACKEND_HOST: str = os.getenv("BACKEND_HOST", "127.0.0.1")
    BACKEND_PORT: int = int(os.getenv("BACKEND_PORT", "8000"))
    MAX_TOOL_OUTPUT_CHARS: int = int(os.getenv("MAX_TOOL_OUTPUT_CHARS", "3000"))

    def build_ssl_context(self) -> ssl.SSLContext:
        """建立載入課程伺服器自簽憑證的 SSLContext。"""
        return ssl.create_default_context(cadata=NMLAB_CA_PEM.strip())


settings = Settings()