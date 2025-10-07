#!/usr/bin/env python3


import re
import urllib.parse
import sys
import itertools
import string

# ---------------------------------------------------------------------
# Utility cipher functions
# ---------------------------------------------------------------------
# These helper functions attempt to "undo" simple ciphers attackers
# might use to hide SQL keywords. They operate only on alphabetic chars.

def affine_decrypt(s, a, b):
    """
    Try to decrypt text encrypted with an Affine cipher using parameters (a, b).
    Affine encryption: E(x) = (a*x + b) mod 26
    Decryption needs modular inverse of a (a_inv).
    If a is not invertible modulo 26, return the original string.
    """
    try:
        a_inv = pow(a, -1, 26)  # modular multiplicative inverse
    except ValueError:
        # a has no inverse mod 26 — not a valid candidate
        return s

    def dec(c):
        # Only decrypt alphabetic characters, preserve case
        if 'a' <= c <= 'z':
            x = ord(c) - 97
            y = (a_inv * ((x - b) % 26)) % 26
            return chr(y + 97)
        if 'A' <= c <= 'Z':
            x = ord(c) - 65
            y = (a_inv * ((x - b) % 26)) % 26
            return chr(y + 65)
        return c

    return ''.join(dec(c) for c in s)

def vigenere_decrypt_with_key(s, key):
    """
    Try to decrypt text using a Vigenère key.
    This subtracts the key letters from the ciphertext letters.
    Non-alpha chars are left unchanged.
    """
    res = []
    key_bytes = [ord(k.lower()) - 97 for k in key]
    j = 0
    for c in s:
        if c.isalpha():
            base = 97 if c.islower() else 65
            k = key_bytes[j % len(key_bytes)]
            dec = chr((ord(c) - base - k) % 26 + base)
            res.append(dec)
            j += 1
        else:
            res.append(c)
    return ''.join(res)

# ---------------------------------------------------------------------
# Core detector function
# ---------------------------------------------------------------------
# The function below follows the algorithm steps:
# 1) normalize input and keep original
# 2) run a cheap raw regex check
# 3) iteratively URL-decode (cheap)
# 4) if still unclear, attempt limited affine and Vigenère decryption
# 5) run plausibility checks and compute a score
# 6) map score to action: ALLOW / ALERT / BLOCK
def sql_injection_detection(input_str, verbose=True):
    # Print the raw input so the output is explainable/auditable
    if verbose:
        print("Input (raw):", input_str)
        print("\nStep 1 — Keep original and create normalized copy")

    original = input_str
    # Normalization: trim and collapse repeated whitespace
    normalized = re.sub(r'\s+', ' ', input_str.strip())
    if verbose:
        print("Normalized copy:", normalized)

    # Running numeric score (accumulates evidence between 0 and 1)
    score = 0.0
    reasons = []

    # Step 2 — fast cheap regex check
    # This detects obvious SQL keywords in the raw input (case-insensitive).
    if verbose:
        print("\nStep 2 — Fast cheap check (raw regex)")
    sql_regex = re.compile(r'(?i)\b(select|insert|update|delete|union|or|and)\b.*')
    if sql_regex.search(normalized):
        # Direct match in raw input is a strong signal
        score += 0.8
        reasons.append("direct SQL pattern match in raw input")
        if verbose:
            print("→ SQL pattern matched in raw input; score =", score)
    else:
        if verbose:
            print("→ No SQL pattern in raw input")

    # Step 3 — Iterative decoding (URL decoding layers)
    # Attackers often double-encode payloads (%25... etc.). We try a small
    # number of decoding layers (2 here) and check after each decode.
    decoded = normalized
    decode_layers = 2
    decode_matched = False
    for layer in range(1, decode_layers + 1):
        if verbose:
            print(f"\nStep 3.{layer} — URL decode layer {layer}")
        # Perform one URL-decode step (turn %20 -> space, %3B -> ;, etc.)
        decoded = urllib.parse.unquote(decoded)
        if verbose:
            print("After decode:", decoded)
        # After decoding, test for simple SELECT ... FROM structure
        if re.search(r'(?i)\bselect\b.*\bfrom\b', decoded):
            # Match after decoding is still a strong signal but slightly weaker
            score += 0.6
            reasons.append(f"decode-layer-{layer} → match SELECT/FROM")
            decode_matched = True
            if verbose:
                print(f"→ SQL pattern matched after {layer} decode(s); score = {score:.2f}")
            break

    # Step 4 — Affine cipher attempts (limited)
    # If decoding didn't reveal a match, try simple Affine decryptions.
    # We restrict 'a' to common coprime values with 26 to keep this cheap.
    if not decode_matched:
        if verbose:
            print("\nStep 4 — Affine cipher attempts (limited set)")
        affine_a_values = [1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25]
        affine_found = False
        for a in affine_a_values:
            if affine_found:
                break
            for b in range(0, 26):
                cand = affine_decrypt(decoded, a, b)
                # Test candidate plaintext for SELECT ... FROM
                if re.search(r'(?i)\bselect\b.*\bfrom\b', cand):
                    # weight for shift/affine family
                    score += 0.5
                    reasons.append(f"affine a={a},b={b} → match")
                    affine_found = True
                    if verbose:
                        print(f"→ affine a={a},b={b} produced match; score = {score:.2f}")
                    break

    # Step 5 — Vigenère attempts (dictionary + short brute force)
    # Try a short list of likely keys, then a small brute-force for keys length 1..2.
    if not decode_matched:
        if verbose:
            print("\nStep 5 — Vigenère attempts (dictionary + short brute force)")
        vigenere_dict = ["key", "pass", "sql", "admin", "secret"]
        vig_found = False
        # Try dictionary keys first — cheap and effective for some obfuscations
        for k in vigenere_dict:
            cand = vigenere_decrypt_with_key(decoded, k)
            if re.search(r'(?i)\bselect\b.*\bfrom\b', cand):
                score += 0.5
                reasons.append(f"vigenere key={k} → match")
                vig_found = True
                if verbose:
                    print(f"→ vigenere key='{k}' matched; score = {score:.2f}")
                break

        # If dictionary didn't match, try small brute force keys (length 1..2)
        # This is intentionally small; length 3 grows to ~17576 tries and can be slow.
        if not vig_found:
            for L in (1, 2):
                if vig_found:
                    break
                for tup in itertools.product(string.ascii_lowercase, repeat=L):
                    k = ''.join(tup)
                    cand = vigenere_decrypt_with_key(decoded, k)
                    if re.search(r'(?i)\bselect\b.*\bfrom\b', cand):
                        score += 0.5
                        reasons.append(f"vigenere brute key={k} → match")
                        vig_found = True
                        if verbose:
                            print(f"→ vigenere brute key='{k}' matched; score = {score:.2f}")
                        break
                if vig_found:
                    break

    # Step 6 — Plausibility checks on the best candidate
    # Determine whether the recovered candidate looks like readable SQL English.
    candidate = decoded
    if verbose:
        print("\nStep 6 — Plausibility checks on decoded candidate")
        print("Decoded candidate:", candidate)
    if len(candidate) == 0:
        ascii_ratio = 0.0
    else:
        # ASCII printable ratio: fraction of characters that are human-printable
        ascii_ratio = sum(1 for c in candidate if 32 <= ord(c) <= 126) / len(candidate)
    if verbose:
        print(f"ASCII printable ratio = {ascii_ratio:.2f}")

    # If candidate is printable and contains SELECT ... FROM in order,
    # give a plausibility boost to the score.
    if ascii_ratio > 0.85 and re.search(r'(?i)\bselect\b.*\bfrom\b', candidate):
        score += 0.2
        reasons.append("plausibility: ascii high & select/from order")
        if verbose:
            print("→ Plausibility bump applied; score =", score)

    # Step 7 — Resource governance (demo prints)
    # In a real system we would stop or continue based on elapsed time and partial score.
    if verbose:
        print("\nStep 7 — Resource governance check")
        print("Partial score =", score)
        if score < 0.4:
            print("→ Below 0.4; expensive transforms WOULD run in full system")
        else:
            print("→ Score high enough; skipping expensive transforms in demo")

    # Step 8 & 9 — Final aggregation and mapping to action
    final_score = min(1.0, score)
    if final_score >= 0.7:
        action = "BLOCK"
    elif final_score >= 0.2:
        action = "ALERT"
    else:
        action = "ALLOW"

    if verbose:
        print("\nStep 8 — Final aggregation and clipping")
        print("Final detection score (p1):", round(final_score, 3))
        print("\nStep 9 — Map score to action")
        print("Decision:", action)
        print("\nStep 10 — Return and logging")
        print("Reasons:", reasons)

    # Return a human-friendly dictionary summarizing results
    return {"p1": round(final_score, 3), "action": action, "reasons": reasons, "candidate": candidate}

# ---------------------------------------------------------------------
# Demo runner: runs some test inputs if the script is executed directly.
# ---------------------------------------------------------------------
def main():
    demo_inputs = [
        "%253B%2520SeLeCt%2520*%2520from%2520users%2520--",  # double-encoded SELECT
        "id=10; SELECT * FROM users --",                   # plain injection
        "data=U0VMRUNUICogRlJPTSAgdXNlcnMgLS0=",           # base64 SELECT *
        "gurer vf n frperg",                               # rot13 example text
        "UGNGEV * HTQO wugtu --",
    ]

    if len(sys.argv) > 1:
        res = sql_injection_detection(sys.argv[1], verbose=True)
        print("\nResult:", res)
    else:
        for inp in demo_inputs:
            print("\n" + "=" * 70)
            r = sql_injection_detection(inp, verbose=True)
            print("Result:", r)

if __name__ == '__main__':
    main()
