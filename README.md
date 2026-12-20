# jwt-decoder-offline

[![CI](https://github.com/DarkSoul-96/jwt-decoder-offline/actions/workflows/ci.yml/badge.svg)](https://github.com/DarkSoul-96/jwt-decoder-offline/actions/workflows/ci.yml)

**Decode any JWT on your own machine — header, claims, expiry & safety warnings, never pasted into a website.**
For developers and cybersecurity learners who need to inspect a token without handing it to an online decoder. No dependencies, no network calls.

**فك أي JWT على جهازك — الترويسة والمحتوى والانتهاء وتحذيرات الأمان، من غير ما تلزقه في أي موقع.**
للمطورين ودارسي الأمن السيبراني اللي عايزين يفحصوا توكن من غير ما يسلّموه لموقع. من غير مكتبات، ومن غير أي اتصال بالشبكة.

> **Transparency | الشفافية:** Built with AI assistance under Mohamed's supervision and review — not hand-written by him, and never claimed to be.
> اتعمل بمساعدة الذكاء الاصطناعي وتحت إشراف محمد ومراجعته — مش مكتوب بإيده، ومش بندّعي غير كده.

> ⚠️ **Decoding is not verifying.** Anyone can forge the payload you see. This tool reads structure only and never checks the signature — never trust a token just because it decodes.
> ⚠️ **الفك مش تحقق.** أي حد يقدر يزوّر المحتوى اللي شايفه. الأداة بتقرأ البنية بس ومبتتحققش من التوقيع — متثقش في توكن لمجرد إنه اتفك.

## Try it | جرّب

```bash
git clone https://github.com/DarkSoul-96/jwt-decoder-offline.git
cd jwt-decoder-offline
python3 jwt_decoder.py --file examples/demo-token.txt
```

```text
== Header ==
  alg: "RS256"
  typ: "JWT"
== Payload (claims) ==
  iss: "https://example.com"  # Issuer — who created the token
  sub: "user-42"  # Subject — who the token is about
  name: "Demo User"
  iat: 2030-01-01 00:00:00 UTC  # Issued at
  exp: 2030-01-01 02:00:00 UTC  # Expiration time
== Signature ==
  23 chars, fingerprint c69ac20e
== Status ==
  not expired (signature NOT verified) — expires in 1h 0m
== Warnings ==
  none
```

## Details | التفاصيل

```bash
# Paste the token directly (a "Bearer " prefix is tolerated)
python3 jwt_decoder.py "eyJhbGciOi..."

# Or pipe it, so it stays out of your shell history
cat token.txt | python3 jwt_decoder.py -

# Arabic labels | عناوين بالعربية
python3 jwt_decoder.py --lang ar --file examples/demo-token.txt

# Machine-readable output for scripts
python3 jwt_decoder.py --json --file examples/demo-token.txt

# Judge expiry at a past moment (e.g. from a log line)
python3 jwt_decoder.py --at 1893459600 --file examples/demo-token.txt
```

### Example tokens | توكنات للتجربة

Safe, fake tokens in `examples/` — try each warning yourself:

```bash
python3 jwt_decoder.py --file examples/demo-token.txt       # healthy, not expired (exit 0)
python3 jwt_decoder.py --file examples/expired-token.txt    # EXPIRED + HS256 warning (exit 1)
python3 jwt_decoder.py --file examples/alg-none-token.txt   # alg=none, UNSIGNED warning
python3 jwt_decoder.py --file examples/malformed-token.txt  # not a JWT structure (exit 2)
```

توكنات وهمية آمنة في `examples/` جرّب بيها كل تحذير بنفسك: سليم، منتهي، غير موقّع، ومشوّه البنية.

What it checks for you:

- **Expiry** — expired / not-yet-valid / no `exp` at all, with human-readable times (UTC) and time remaining.
- **Unsigned tokens** — `alg: none`, or an empty signature hiding behind a real `alg`.
- **Shared-secret algorithms** — `HS256`/`HS384`/`HS512`, where one leaked secret forges everything.
- **Over-long lifetimes** — more than 30 days between `iat` and `exp`.
- **Secrets in the payload** — `password`, `api_key`, … JWT payloads are readable by anyone who holds the token.

The signature itself is never printed — only its length and a short fingerprint — so you can share a report without leaking the token.

Exit codes: `0` = decoded and not expired, `1` = expired or not yet valid, `2` = not a valid JWT structure. Handy in scripts and CI.

- Python 3.9+, standard library only. Fully offline — it never sends, resolves, or verifies anything online.

### Tests | الاختبارات

```bash
python3 -m unittest discover -s tests -b
# Ran 20 tests ... OK
```

### License | الترخيص

MIT — see [LICENSE](LICENSE).
