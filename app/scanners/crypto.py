from __future__ import annotations

import ast
import re

from app.indexer.js_index import mask
from app.scanners.base import RawFinding, ScanContext, Scanner

PASSWORD_CTX = re.compile(r"(pass(word|wd)?|pwd|credential|login|user_?hash)", re.I)
TOKEN_CTX = re.compile(r"(token|secret|otp|nonce|salt|session|reset|key|code|pin|password|auth|csrf|verify|invite)", re.I)
NONSEC_CTX = re.compile(r"(etag|cache|checksum|fingerprint|filename|color|colour|shuffle|sample|jitter|retry|delay|demo|random_name)", re.I)
WEAK_HASHES = {"md5", "sha1", "md4", "md2"}


def _name(node) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        b = _name(node.value)
        return f"{b}.{node.attr}" if b else node.attr
    return ""


class CryptoScanner(Scanner):
    name = "sherlock-crypto"
    label = "Sherlock weak-cryptography checks"

    def run(self, ctx: ScanContext) -> list[RawFinding]:
        out = []
        for f in ctx.files_by_lang("Python"):
            out += self._python(ctx, f["path"])
        for f in ctx.files_by_lang("JavaScript", "TypeScript"):
            out += self._js(ctx, f["path"])
        return out

    def _context(self, ctx, path, line) -> str:
        sym = ctx.enclosing_symbol(path, line)
        around = " ".join(ctx.lines(path)[max(0, line - 3): line + 1])
        return f"{sym['qualname'] if sym else ''} {sym['signature'] if sym else ''} {around}"

    def _python(self, ctx: ScanContext, path: str) -> list[RawFinding]:
        tree = ctx.tree(path)
        if tree is None:
            return []
        out = []
        test = ctx.is_test(path)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            fn = _name(node.func)
            line = node.lineno
            # hashlib.md5(...) / hashlib.new("md5")
            algo = None
            if fn.startswith("hashlib.") and fn.split(".")[-1] in WEAK_HASHES:
                algo = fn.split(".")[-1]
            elif fn in WEAK_HASHES and re.search(r"from\s+hashlib\s+import", ctx.text(path)):
                algo = fn
            elif fn == "hashlib.new" and node.args and isinstance(node.args[0], ast.Constant) \
                    and str(node.args[0].value).lower() in WEAK_HASHES:
                algo = str(node.args[0].value).lower()
            if algo:
                if any(k.arg == "usedforsecurity" and isinstance(k.value, ast.Constant) and k.value.value is False
                       for k in node.keywords):
                    continue   # explicitly declared non-security use
                c = self._context(ctx, path, line)
                if PASSWORD_CTX.search(c):
                    out.append(self._f(ctx, path, line, f"Weak password hashing ({algo.upper()})",
                                       "low" if test else "high", "high", f"weak-password-hash-{algo}",
                                       f"Passwords are hashed with {algo.upper()}, which is fast and unsalted here: "
                                       f"leaked hashes can be cracked quickly. Use bcrypt, argon2 or scrypt.",
                                       cwe="CWE-916"))
                elif NONSEC_CTX.search(c):
                    continue
                else:
                    out.append(self._f(ctx, path, line, f"{algo.upper()} hash used (purpose unclear)", "low", "low",
                                       f"weak-hash-{algo}",
                                       f"{algo.upper()} is broken for security purposes. If this hash protects "
                                       f"integrity, passwords or tokens, use SHA-256+ or a password hash.",
                                       cwe="CWE-328"))
                continue
            # random module for security values
            if fn.startswith("random.") and fn.split(".")[-1] in {
                    "random", "randint", "choice", "choices", "randrange", "getrandbits", "sample", "uniform"}:
                c = self._context(ctx, path, line)
                if TOKEN_CTX.search(c) and not NONSEC_CTX.search(c):
                    out.append(self._f(ctx, path, line, "Predictable random value used for a security token",
                                       "low" if test else "medium", "medium", "insecure-random",
                                       "The `random` module is predictable. Security tokens, OTPs and reset codes "
                                       "must come from the `secrets` module.", cwe="CWE-338"))
                continue
            # weak ciphers / ECB
            if re.search(r"(DES|DES3|ARC4|ARC2|Blowfish|RC4)\.new$", fn) or fn.endswith("algorithms.TripleDES"):
                out.append(self._f(ctx, path, line, "Weak cipher algorithm", "high", "high", "weak-cipher",
                                   "A broken or deprecated cipher is used. Use AES-GCM or ChaCha20-Poly1305.",
                                   cwe="CWE-327"))
            if any(isinstance(a, ast.Attribute) and a.attr == "MODE_ECB" for a in node.args) or fn.endswith("modes.ECB"):
                out.append(self._f(ctx, path, line, "Block cipher in ECB mode", "high", "high", "ecb-mode",
                                   "ECB mode leaks patterns in the plaintext. Use an authenticated mode (GCM).",
                                   cwe="CWE-327"))
            # JWT without verification / alg none
            if fn.endswith("jwt.decode") or fn == "decode" and "jwt" in ctx.text(path):
                src = ast.get_source_segment(ctx.text(path), node) or ""
                if re.search(r"verify_signature['\"]?\s*:\s*False|verify\s*=\s*False", src):
                    out.append(self._f(ctx, path, line, "JWT signature verification disabled", "high", "high",
                                       "jwt-no-verify", "Tokens are decoded without verifying their signature, so "
                                       "anyone can forge them.", cwe="CWE-347"))
                if re.search(r"algorithms\s*=\s*\[[^\]]*['\"]none['\"]", src, re.I):
                    out.append(self._f(ctx, path, line, "JWT 'none' algorithm accepted", "high", "high",
                                       "jwt-alg-none", "The 'none' algorithm means unsigned tokens are accepted.",
                                       cwe="CWE-347"))
        return out

    def _js(self, ctx: ScanContext, path: str) -> list[RawFinding]:
        text = ctx.text(path)
        masked = mask(text)
        out = []
        test = ctx.is_test(path)
        for m in re.finditer(r"createHash\(\s*['\"](md5|sha1|md4)['\"]", text):
            if masked[m.start()].isspace():
                continue
            line = text.count("\n", 0, m.start()) + 1
            c = self._context(ctx, path, line)
            algo = m.group(1)
            if PASSWORD_CTX.search(c):
                out.append(self._f(ctx, path, line, f"Weak password hashing ({algo.upper()})", "low" if test else "high",
                                   "high", f"weak-password-hash-{algo}",
                                   f"Passwords are hashed with {algo.upper()}. Use bcrypt or argon2.", cwe="CWE-916"))
            elif not NONSEC_CTX.search(c):
                out.append(self._f(ctx, path, line, f"{algo.upper()} hash used (purpose unclear)", "low", "low",
                                   f"weak-hash-{algo}", f"{algo.upper()} is broken for security purposes.",
                                   cwe="CWE-328"))
        for m in re.finditer(r"Math\.random\(\)", masked):
            line = text.count("\n", 0, m.start()) + 1
            c = self._context(ctx, path, line)
            if TOKEN_CTX.search(c) and not NONSEC_CTX.search(c):
                out.append(self._f(ctx, path, line, "Predictable random value used for a security token",
                                   "low" if test else "medium", "medium", "insecure-random",
                                   "Math.random() is predictable. Use crypto.randomUUID() / crypto.getRandomValues() "
                                   "or crypto.randomBytes().", cwe="CWE-338"))
        for m in re.finditer(r"createCipheriv?\(\s*['\"]([^'\"]+)['\"]", text):
            alg = m.group(1).lower()
            line = text.count("\n", 0, m.start()) + 1
            if re.search(r"des|rc4|rc2|blowfish|ecb", alg):
                out.append(self._f(ctx, path, line, f"Weak cipher ({alg})", "high", "high", "weak-cipher",
                                   "Use aes-256-gcm.", cwe="CWE-327"))
            elif "createCipher(" in m.group(0):
                out.append(self._f(ctx, path, line, "Deprecated crypto.createCipher()", "medium", "high",
                                   "deprecated-createcipher", "createCipher derives keys with MD5 and no IV. "
                                   "Use createCipheriv with a random IV.", cwe="CWE-327"))
        for m in re.finditer(r"algorithms?\s*:\s*\[?\s*['\"]none['\"]", text, re.I):
            line = text.count("\n", 0, m.start()) + 1
            out.append(self._f(ctx, path, line, "JWT 'none' algorithm", "high", "high", "jwt-alg-none",
                               "Unsigned tokens would be accepted.", cwe="CWE-347"))
        return out

    def _f(self, ctx, path, line, title, sev, conf, rule, msg, cwe) -> RawFinding:
        return RawFinding(category="weak_crypto", title=title, severity=sev, confidence=conf, file=path,
                          line_start=line, message=msg, tool="sherlock", rule_id=rule, cwe=cwe,
                          snippet=ctx.snippet(path, line))
