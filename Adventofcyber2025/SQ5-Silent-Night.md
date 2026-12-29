**Author:** Pruthvi

**Category:** Digital Forensics (Memory + Packet Analysis)

**Difficulty:** Hard

**Status:** Authorized testing on my own TryHackMe instance (lab environment)

> ⚠️ **Spoiler note:** The flag and lab secrets are hidden on purpose. Follow the steps and you will get them yourself.
> 

## 0. The Story in One Minute

We get two pieces of evidence from Clara's laptop:

- `memory.mem`: a copy of the laptop's RAM
- `capture.pcapng`: a recording of its network traffic

The whole room is one chain:

1. A suspicious program loads a **fake DLL**.
2. The fake DLL builds a secret **token**.
3. The program talks to a server over **weakly encrypted** HTTPS.
4. We decrypt the traffic and use the token to open the hidden message.

There is no privilege escalation here. This is a forensics room.

**Tools:** Volatility 3, Ghidra, Wireshark, Python, CyberChef

## 1. Find the Suspicious Program

**Volatility** reads a memory image and shows what was running.

```bash
vol -f memory.mem windows.pslist
vol -f memory.mem windows.cmdline
```

`DepotView.exe` (PID **8844**) stands out. It runs from a user folder:

```
C:\Users\clara.frost\AppData\Local\CypherCreek\DepotView\DepotView.exe
```

## 2. Spot the Fake DLL

A **DLL** is a file of shared code that programs load.

```bash
vol -f memory.mem windows.dlllist --pid 8844
```

There are **two** version DLLs:

| DLL | Loaded from | Verdict |
| --- | --- | --- |
| `version.dll` | `C:\Windows\System32` | Real |
| `VERSION.dll` | The DepotView folder | Fake |

This is called **DLL side-loading**: Windows picks up the file sitting next to the program, so the attacker's code runs inside it.

Save the DLLs so we can study the fake one:

```bash
mkdir out
vol -o out -f memory.mem windows.dlllist --pid 8844 --dump
```

## 3. Read the Fake DLL in Ghidra

**Ghidra** turns a compiled file back into readable code.

1. Import the fake `VERSION.dll` from the `out` folder and let it auto-analyze.
2. Open **Symbol Tree → Exports → VerQueryValueW**.

In the code you will see:

- It waits for the program to ask for a value called `DepotToken`.
- It reads an environment variable called `DEPOT_SESSION`.
- It **XORs** that variable with 23 bytes stored inside the DLL.

In simple words:

```
token = DEPOT_SESSION  XOR  23 hidden bytes   (the variable repeats as needed)
```

**XOR** is a simple way of mixing two values. Copy the 23 bytes (hex) from Ghidra. You need them in Step 7.

## 4. Get the Environment Variable

An **environment variable** is a setting a running program keeps in memory, so it is still in our dump.

```bash
vol -f memory.mem windows.envars --pid 8844
```

Note down the value of `DEPOT_SESSION`.

## 5. Find the Secret Connection

Open `capture.pcapng` in Wireshark. Most of the traffic is normal Windows noise. Filter for the start of HTTPS connections:

```
tls.handshake.type == 1
```

One stands out: **`silent-night.thm`** at `192.168.1.141`.

Click the server's reply and look at two things:

- **Cipher suite:** `TLS_RSA_WITH_AES_128_GCM_SHA256`
- **Certificate:** self-signed, only **1024-bit** RSA

Why this matters: with this older "RSA key exchange", anyone who gets the server's private key can decrypt the recorded traffic later.

## 6. Break the Weak Key and Decrypt

An RSA public key contains a big number `n`, made by multiplying two primes. Here the two primes are **very close together**, so a method called **Fermat factorization** finds them almost instantly.

**6a. Export the certificate.** In the server's Certificate message, expand down to the certificate, right-click it, choose **Export Packet Bytes**, and save it as `cert.der`.

**6b. Rebuild the private key.** Save this as `make_key.py` and run `python3 make_key.py` (needs the `cryptography` package, Python 3.8+):

```python
from math import isqrt
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

cert = x509.load_der_x509_certificate(open("cert.der", "rb").read())
pub = cert.public_key().public_numbers()
n, e = pub.n, pub.e

# Fermat: search for a and b where n = a*a - b*b
a = isqrt(n)
if a * a < n:
    a += 1
while isqrt(a * a - n) ** 2 != a * a - n:
    a += 1
b = isqrt(a * a - n)
p, q = a + b, a - b

d = pow(e, -1, (p - 1) * (q - 1))
key = rsa.RSAPrivateNumbers(
    p, q, d,
    rsa.rsa_crt_dmp1(d, p), rsa.rsa_crt_dmq1(d, q), rsa.rsa_crt_iqmp(p, q),
    pub,
).private_key()

open("server.key", "wb").write(key.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption(),
))
print("Saved server.key")
```

**6c. Load the key into Wireshark.** Go to **Edit → Preferences → RSA Keys** (on some versions: **Protocols → TLS → RSA keys list**) and add `server.key`. If asked for details, use IP `192.168.1.141`, port `443`, protocol `http`.

Now the hidden request appears:

```
GET /manifest/latest HTTP/1.1
```

Right-click it and choose **Follow → HTTP Stream**. The reply is a small JSON file:

```json
{
  "cipher": "rc4",
  "key": "depot token",
  "encoding": "hex",
  "sealed": "<hex data>"
}
```

`depot token` is **not** the password itself. It means "use the token from Step 3".

## 7. Build the Token and Open the Message

Save this as `build_token.py` and fill in your two values:

```python
session = b"PASTE_DEPOT_SESSION_VALUE"
hidden = bytes.fromhex("PASTE_23_BYTES_FROM_GHIDRA")

token = bytes(h ^ session[i % len(session)] for i, h in enumerate(hidden))
print(token.decode())
```

The token is readable text and is the **first half of the flag**.

Then open **CyberChef**:

1. Paste the `sealed` value into the input.
2. Add **From Hex**.
3. Add **RC4**. Set the passphrase to your token and its type to **UTF8**, with input **Latin1** and output **Latin1**.

The output is the **second half**. Join the two halves for the flag: `THM{...}`

## 8. What We Learned

- **Check where a DLL loads from**, not just its name.
- **Secrets stay in memory**, including environment variables.
- **Weak keys break encryption.** Close primes make RSA easy to crack.
- **Use forward secrecy** (ECDHE or TLS 1.3), so a stolen key cannot open old traffic.
- **One clue is not enough.** Memory gave the token, the network gave the locked message.

## References

- Video walkthrough
- Hashnode: Side Quest 5 walkthrough
- GitHub: shadow-ciper/pcap-triage
