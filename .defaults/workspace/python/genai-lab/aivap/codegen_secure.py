"""AI writes code; a scanner checks it BEFORE you accept it.

    python aivap/codegen_secure.py                      two versions of one function: one fails, one passes
    python aivap/codegen_secure.py C:\\path\\to\\file.php    check your own files (exit code 1 = rejected)
    python aivap/codegen_secure.py --real               let a real model write both (OpenRouter)

A short rule list for teaching: passing it does not prove code is secure. In CI, use Semgrep or CodeQL.
"""
import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import _model  # noqa: E402

SQL = r"(SELECT\s.+?\sFROM|INSERT\s+INTO|UPDATE\s.+?\sSET|DELETE\s+FROM)\s"
RULES = [
    (r'"%s[^"\n]*(\$|\{\$)' % SQL, "SQL built from a variable: use a prepared statement"),
    (r"""["']%s[^\n]*["']\s*(\.(?!\w+\()|\+|%%)\s*[$\w(]""" % SQL, "SQL joined to a variable: use a prepared statement"),
    (r"""\bf["']%s[^\n]*\{|["']%s[^\n]*["']\.format\(""" % (SQL, SQL), "SQL built from a variable: use a prepared statement"),
    (r"(?<![\w>.])(md5|sha1)\(|\bhashlib\.(md5|sha1)\(", "weak hash: use Argon2id for passwords"),
    (r"(?<![\w>.])(eval|exec|shell_exec|passthru|system|popen)\(|\bos\.(system|popen)\(|shell=True",
     "runs text as code or a command: avoid it"),
    (r"\becho\b(?![^;\n]*(htmlspecialchars|htmlentities|\be\())[^;\n]*\$_(GET|POST|REQUEST|COOKIE)",
     "user input printed without escaping: use htmlspecialchars()"),
    (r"""(password|passwd|secret|api_?key|token)\s*=\s*["'][^"'\s]{8,}["']|\bsk-[\w-]{12,}""",
     "secret in the code: move it to configuration"),
]
SAMPLES = [
    ("Write a PHP login function.", '''function login($pdo, $email, $password) {
    $hash = md5($password);
    $row = $pdo->query("SELECT * FROM users WHERE email = '$email' AND hash = '$hash'")->fetch();
    return $row ? $row['id'] : null;
}'''),
    ("Write a PHP login function. Use PDO prepared statements and password_verify, and select only "
     "the columns you need.", '''function login(PDO $pdo, string $email, string $password): ?int {
    $q = $pdo->prepare('SELECT id, hash FROM users WHERE email = ?');
    $q->execute([$email]);
    $row = $q->fetch();
    return $row && password_verify($password, $row['hash']) ? (int) $row['id'] : null;
}'''),
]


def scan(code):
    """[(line number, message)] for every rule that matches."""
    return sorted({(code.count("\n", 0, m.start()) + 1, message)
                   for pattern, message in RULES for m in re.finditer(pattern, code, re.I)})


def gate(code):
    findings = scan(code)
    for line, message in findings:
        print("  line %-4d %s" % (line, message))
    print("GATE: %s\n" % ("REJECTED, %d finding(s)" % len(findings) if findings else "passed. Now review it yourself."))
    return not findings


def main():
    p = argparse.ArgumentParser(description="Check AI-written code before accepting it.")
    p.add_argument("files", nargs="*", help="your own files to check")
    p.add_argument("--real", action="store_true", help="a real model writes the code (OpenRouter)")
    argv = sys.argv[1:] + ["#"]   # Command Prompt passes on a note copied with the command
    a = p.parse_args(argv[:argv.index("#")])
    if a.files:
        ok = True
        for name in a.files:
            print(name)
            try:
                with open(name, encoding="utf-8", errors="replace") as f:
                    ok = gate(f.read()) and ok
            except OSError as e:
                sys.exit("Cannot read it: %s" % e.strerror)
        sys.exit(0 if ok else 1)
    if a.real:
        _model.use_real()
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(errors="replace")
    for prompt, code in SAMPLES:
        print('PROMPT: "%s"' % prompt)
        if _model.real:
            reply = _model.complete("You write short PHP functions. Reply with code only.", "", prompt, True)
            code = reply if _model.real else code           # it falls back when the network fails
        print(code)
        gate(code)
    print("Same task, different prompt. The gate decides, not how confident the assistant sounds.")


if __name__ == "__main__":
    main()
