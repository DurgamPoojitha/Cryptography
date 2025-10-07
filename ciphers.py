#!/usr/bin/env python3


import re
import urllib.parse
import sys
import itertools
import string
import base64
from Crypto.Cipher import AES, DES  

# ---------------------------------------------------------------------
#  STEP 1: HELPER FUNCTIONS FOR DECODING / DECRYPTION
# ---------------------------------------------------------------------

def affine_decrypt(s, a, b):
    """
    Decrypts a string using the Affine cipher formula:
    D(x) = a_inv * (x - b) mod 26
    Used to reverse simple letter substitution (e.g., shifting characters).
    """
    try:
        a_inv = pow(a, -1, 26)  # modular inverse of a (needed for decryption)
    except ValueError:
        return s  # skip invalid 'a' values

    def dec(c):
        # only process alphabetic characters
        if 'a' <= c <= 'z':
            x = ord(c) - 97
            y = (a_inv * ((x - b) % 26)) % 26
            return chr(y + 97)
        if 'A' <= c <= 'Z':
            x = ord(c) - 65
            y = (a_inv * ((x - b) % 26)) % 26
            return chr(y + 65)
        return c  # leave symbols unchanged

    return ''.join(dec(c) for c in s)

def vigenere_decrypt_with_key(s, key):
    """
    Decrypts using Vigenère cipher (a simple key-based letter shift).
    Tries to reveal hidden SQL keywords like SELECT or FROM.
    """
    res, j = [], 0
    key_bytes = [ord(k.lower()) - 97 for k in key]
    for c in s:
        if c.isalpha():
            base = 97 if c.islower() else 65
            k = key_bytes[j % len(key_bytes)]
            res.append(chr((ord(c) - base - k) % 26 + base))
            j += 1
        else:
            res.append(c)
    return ''.join(res)

def try_aes_des_decryptions(b64text):
    """
     Tries AES and DES decryption on Base64-decoded ciphertext with demo keys.
    This mimics an attacker using simple encryption to hide injection payloads.
    Returns a list of possible plaintexts.
    """
    results = []
    try:
        ciphertext = base64.b64decode(b64text)
    except Exception:
        return results  # if not valid Base64, skip

    aes_keys = [b'1234567890123456', b'secretkey123456']  # demo AES keys (16 bytes)
    des_keys = [b'8bytekey', b'demo1234']                 # demo DES keys (8 bytes)
    iv = b'1234567890123456'[:8]  # static IV, only for demo
    from Crypto.Util.Padding import unpad

    # AES decryption attempts
    for k in aes_keys:
        try:
            cipher = AES.new(k, AES.MODE_CBC, iv + iv[:8])
            pt = unpad(cipher.decrypt(ciphertext), AES.block_size, style='pkcs7')
            results.append(("AES", k.decode('utf-8', 'ignore'), pt.decode('utf-8', 'ignore')))
        except Exception:
            continue

    # DES decryption attempts
    for k in des_keys:
        try:
            cipher = DES.new(k, DES.MODE_CBC, iv)
            pt = unpad(cipher.decrypt(ciphertext), DES.block_size, style='pkcs7')
            results.append(("DES", k.decode('utf-8', 'ignore'), pt.decode('utf-8', 'ignore')))
        except Exception:
            continue

    return results


# ---------------------------------------------------------------------
#  STEP 2: MAIN SQL INJECTION DETECTION LOGIC
# ---------------------------------------------------------------------

def sql_injection_detection(input_str, verbose=True):
    """
    Takes a raw user input and runs it through multiple decoding
    and pattern matching stages to detect possible SQL injection attempts.
    """

    if verbose:
        print("Input (raw):", input_str)

    # Clean up input
    normalized = re.sub(r'\s+', ' ', input_str.strip())
    score = 0.0   # suspicion score
    reasons = []  # store reasons for detection

    #Direct pattern matching for SQL keywords
    sql_regex = re.compile(r'(?i)\b(select|insert|update|delete|union|or|and)\b.*')
    if sql_regex.search(normalized):
        score += 0.8
        reasons.append("direct SQL pattern match in raw input")
        if verbose:
            print("→ SQL pattern matched in raw input; score =", score)

    decoded = normalized
    decode_matched = False

    # URL decoding layers (handle % encoding)
    for layer in range(1, 3):
        if verbose:
            print(f"\nStep 3.{layer} — URL decode layer {layer}")
        decoded = urllib.parse.unquote(decoded)
        if re.search(r'(?i)\bselect\b.*\bfrom\b', decoded):
            score += 0.6
            reasons.append(f"decode-layer-{layer} → match SELECT/FROM")
            decode_matched = True
            break

    #Affine cipher detection
    if not decode_matched:
        if verbose:
            print("\nStep 4 — Affine cipher attempts")
        affine_a_values = [1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25]
        for a in affine_a_values:
            for b in range(0, 26):
                cand = affine_decrypt(decoded, a, b)
                if re.search(r'(?i)\bselect\b.*\bfrom\b', cand):
                    score += 0.5
                    reasons.append(f"affine a={a},b={b} → match")
                    decode_matched = True
                    if verbose:
                        print(f"→ affine a={a},b={b} matched; score={score:.2f}")
                    break
            if decode_matched:
                break

    # Vigenère cipher detection
    if not decode_matched:
        if verbose:
            print("\nStep 5 — Vigenère attempts")
        for key in ["key", "pass", "sql", "admin"]:
            cand = vigenere_decrypt_with_key(decoded, key)
            if re.search(r'(?i)\bselect\b.*\bfrom\b', cand):
                score += 0.5
                reasons.append(f"vigenere key={key} → match")
                decode_matched = True
                break

    #  AES/DES decryption attempts
    if not decode_matched:
        if verbose:
            print("\nStep 6 — AES/DES decryption attempts")
        for (algo, key, plaintext) in try_aes_des_decryptions(decoded):
            if re.search(r'(?i)\bselect\b.*\bfrom\b', plaintext):
                score += 0.5
                reasons.append(f"{algo} key={key} → match SQL pattern")
                decode_matched = True
                if verbose:
                    print(f"→ {algo} matched using key='{key}'; score={score:.2f}")
                break

    # Plausibility check (is it readable text & valid SQL order?)
    candidate = decoded
    ascii_ratio = sum(1 for c in candidate if 32 <= ord(c) <= 126) / max(1, len(candidate))
    if ascii_ratio > 0.85 and re.search(r'(?i)\bselect\b.*\bfrom\b', candidate):
        score += 0.2
        reasons.append("plausibility: ascii high & select/from order")

    #  Final decision based on total suspicion score
    final_score = min(1.0, score)
    action = "BLOCK" if final_score >= 0.7 else "ALERT" if final_score >= 0.2 else "ALLOW"

    if verbose:
        print("\nStep 7 — Final decision")
        print(f"Final Score: {final_score:.2f} → {action}")
        print("Reasons:", reasons)

    # Return a structured result
    return {"p1": round(final_score, 3), "action": action, "reasons": reasons}


# ---------------------------------------------------------------------
#  STEP 3: DEMO TEST CASES
# ---------------------------------------------------------------------

def main():
    """
    Runs sample test cases demonstrating how different encoding or
    encryption tricks are detected by the algorithm.
    """
    demo_inputs = [
        "%253B%2520SeLeCt%2520*%2520from%2520users%2520--",  # URL double-encoded SQL
        "id=10; SELECT * FROM users --",                      # Plain SQL injection
        "UGNGEV * HTQO wugtu --",                             # Affine cipher (a=1,b=2)
        "data=U0VMRUNUICogRlJPTSAgdXNlcnMgLS0=",              # Base64 encoded "SELECT * FROM users --"
        "gurer vf n frperg",                                  # ROT13 "there is a secret"
    ]

    # Run with command-line argument or default test cases
    if len(sys.argv) > 1:
        res = sql_injection_detection(sys.argv[1], verbose=True)
        print("\nResult:", res)
    else:
        for inp in demo_inputs:
            print("\n" + "=" * 70)
            res = sql_injection_detection(inp, verbose=True)
            print("Result:", res)


# ---------------------------------------------------------------------
# Run the demo
# ---------------------------------------------------------------------
if __name__ == '__main__':
    main()
