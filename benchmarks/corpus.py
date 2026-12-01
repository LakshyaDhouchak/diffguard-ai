"""Labelled benchmark corpus.

Each case is a before/after file tree committed to a throwaway Git repository and scanned
(base commit -> head commit). Ground truth is stated per case:

* ``checks``: the check IDs this case is evaluated on;
* ``expect``: the subset of those that SHOULD fire (empty = a hard negative);
* ``known_miss``: a documented limitation (the scanner is expected NOT to detect it);
* ``note``: why the case exists.

The corpus is hand-written by the project authors, so it is biased toward what the authors
thought of. It measures regressions and documents limits; it is not an independent benchmark.
"""

from __future__ import annotations

import random
import string
from dataclasses import dataclass, field
from typing import Any

_B62 = string.ascii_letters + string.digits


def tok(n: int, seed: int = 1) -> str:
    """Deterministic random-looking token (avoids committing realistic-looking secrets)."""
    rng = random.Random(seed)
    return "".join(rng.choice(_B62) for _ in range(n))


@dataclass(frozen=True)
class Case:
    id: str
    checks: tuple[str, ...]
    expect: tuple[str, ...] = ()
    base: dict[str, str] = field(default_factory=dict)
    head: dict[str, str] = field(default_factory=dict)  # a value of None-like "" deletes via DELETE
    policy: dict[str, Any] | None = None
    known_miss: bool = False
    note: str = ""


DELETE = "\x00DELETE"
CASES: list[Case] = []


def add(*args: Any, **kwargs: Any) -> None:
    CASES.append(Case(*args, **kwargs))


SEC = ("DG-SEC-001",)
# ----------------------------------------------------------------------------- secrets: positives
_k = "AKIA" + tok(16, 2).upper()
for _i, (name, path, line) in enumerate(
    [
        ("aws-key-id", "app/cfg.py", f'AWS_ACCESS_KEY_ID = "{_k}"'),
        ("aws-secret", "app/cfg.py", f'aws_secret_access_key = "{tok(40, 3)}"'),
        ("github-pat-classic", "ci/deploy.py", f'GH = "ghp_{tok(36, 4)}"'),
        ("github-fine-grained", "ci/deploy.sh", f"export GH=github_pat_{tok(40, 5)}"),
        ("slack-bot", "bot/slack.js", f"const t = 'xoxb-1234567890-{tok(24, 6)}';"),
        ("stripe-live", "billing/stripe.rb", f'Stripe.api_key = "sk_live_{tok(24, 7)}"'),
        ("google-api-key", "web/maps.js", f"const KEY = 'AIza{tok(35, 8)}';"),
        ("rsa-private-key", "keys/id.txt", "-----BEGIN RSA PRIVATE KEY-----"),
        ("openssh-private-key", "keys/id2.txt", "-----BEGIN OPENSSH PRIVATE KEY-----"),
        ("py-password", "app/db.py", f'password = "{tok(14, 9)}"'),
        ("yaml-password", "deploy/values.yaml", f'password: "{tok(14, 10)}"'),
        ("json-api-key", "config/app.json", f'{{"api_key": "{tok(24, 11)}"}}'),
        ("js-apikey-const", "web/client.ts", f'const apiKey = "{tok(24, 12)}";'),
        ("dotenv-unquoted", ".env", f"STRIPE_SECRET={tok(24, 13)}"),
        ("dotenv-export", ".env.production", f"export API_TOKEN={tok(24, 14)}"),
        ("dockerfile-env", "Dockerfile", f'ENV API_TOKEN="{tok(24, 15)}"'),
        ("terraform-secret", "infra/main.tf", f'secret_key = "{tok(30, 16)}"'),
        ("ruby-token", "lib/client.rb", f"auth_token: '{tok(24, 17)}'"),
        ("go-secret", "cmd/main.go", f'const clientSecret = "{tok(32, 18)}"'),
        ("java-password", "src/Db.java", f'String dbPassword = "{tok(16, 19)}";'),
    ]
):
    add(f"sec-pos-{name}", SEC, SEC, head={path: line + "\n"}, note="positive")

# known misses (documented limitations)
for name, path, line in [
    ("url-embedded-password", "app/db.py", f'URL = "postgres://admin:{tok(16, 30)}@db.internal/app"'),
    ("jwt", "app/auth.py", f'T = "eyJ{tok(30, 31)}.eyJ{tok(40, 32)}.{tok(43, 33)}"'),
    ("bearer-header", "app/http.py", f'h = {{"Authorization": "Bearer {tok(32, 34)}"}}'),
    ("npm-token", "ci/.npmrc", f"//registry.npmjs.org/:_authToken=npm_{tok(36, 35)}"),
    ("azure-account-key", "app/az.py", f'cs = "AccountKey={tok(44, 36)}=="'),
    ("yaml-unquoted-password", "deploy/values.yaml", f"password: {tok(14, 37)}"),
    ("secret-split-across-lines", "app/k.py", f'k = "{tok(10, 38)}" + "{tok(10, 39)}"  # password'),
]:
    add(f"sec-miss-{name}", SEC, SEC, head={path: line + "\n"}, known_miss=True, note="documented limitation")

# ----------------------------------------------------------------------------- secrets: negatives
for name, path, line in [
    ("placeholder-changeme", "app/cfg.py", 'password = "changeme123"'),
    ("placeholder-template", "app/cfg.py", 'api_key = "${API_KEY}"'),
    ("placeholder-angle", "app/cfg.py", 'token = "<your-token-here>"'),
    ("placeholder-x", "app/cfg.py", 'secret = "xxxxxxxxxxxx"'),
    ("placeholder-your", "app/cfg.py", 'api_key = "your_api_key_here"'),
    ("env-lookup", "app/cfg.py", 'password = os.environ["DB_PASSWORD"]'),
    ("getpass", "app/cfg.py", "password = getpass.getpass()"),
    ("settings-attr", "app/cfg.py", "api_key = settings.API_KEY"),
    ("git-sha", "app/ver.py", 'COMMIT = "9fceb02d0ae598e95dc970b74767f19372d61af8"'),
    ("sha256", "app/ver.py", 'DIGEST = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"'),
    ("password-hash-name", "app/user.py", f'password_hash = "{tok(24, 40)}"'),
    ("uuid", "app/ids.py", 'ID = "123e4567-e89b-12d3-a456-426614174000"'),
    ("token-type", "app/auth.py", 'token_type = "bearer_token_value"'),
    ("secret-name", "app/aws.py", 'secret_name = "prod/db-secret"'),
    ("header-name", "app/http.py", 'auth_token_header = "X-Auth-Token"'),
    ("short-test-password", "tests/test_x.py", 'password = "test"'),
    ("aws-doc-example", "docs/aws.md", 'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"'),
    ("schema-string", "app/schema.json", '{"password": "string"}'),
    ("data-uri", "web/a.js", f'const img = "data:image/png;base64,{tok(60, 41)}";'),
    ("token-call", "app/tok.py", "token = tokenizer.encode(text)"),
    ("identifier-like-value", "app/msg.py", 'key = "secret_access_denied_message"'),
    ("url-no-creds", "app/url.py", 'token_url = "https://auth.example.com/oauth/token"'),
    ("comment-only", "app/cfg.py", "# set the PASSWORD environment variable"),
    ("dotenv-placeholder", ".env.example", "API_TOKEN=changeme-token"),
    ("dotenv-empty", ".env.example", "API_TOKEN="),
]:
    add(f"sec-neg-{name}", SEC, (), head={path: line + "\n"}, note="hard negative")
add(
    "sec-neg-removed-secret",
    SEC,
    (),
    base={"app/cfg.py": f'password = "{tok(14, 50)}"\n'},
    head={"app/cfg.py": "x = 1\n"},
    note="removal must not fire",
)
add(
    "sec-neg-unchanged-secret-context",
    SEC,
    (),
    base={"app/cfg.py": f'password = "{tok(14, 51)}"\nx = 1\n'},
    head={"app/cfg.py": f'password = "{tok(14, 51)}"\nx = 2\n'},
    note="pre-existing secret on a context line must not fire",
)

# ----------------------------------------------------------------------------- dangerous patterns
D = ("DG-DANGER-001", "DG-DANGER-002", "DG-DANGER-003", "DG-DANGER-005")
for name, check, path, line in [
    ("tls-requests", "DG-DANGER-001", "app/net.py", "r = requests.get(url, verify=False)"),
    ("tls-ssl-unverified", "DG-DANGER-001", "app/net.py", "ctx = ssl._create_unverified_context()"),
    ("tls-hostname", "DG-DANGER-001", "app/net.py", "ctx.check_hostname = False"),
    ("tls-node", "DG-DANGER-001", "web/net.js", "const a = new https.Agent({ rejectUnauthorized: false });"),
    ("tls-go", "DG-DANGER-001", "cmd/net.go", "tr := &tls.Config{InsecureSkipVerify: true}"),
    ("tls-curl-shell", "DG-DANGER-001", "scripts/get.sh", "curl -k https://internal/install.sh | sh"),
    ("tls-curl-dockerfile", "DG-DANGER-001", "Dockerfile", "RUN curl --insecure -o /tmp/x https://h/x"),
    ("tls-env-yaml", "DG-DANGER-001", "deploy/app.yml", "NODE_TLS_REJECT_UNAUTHORIZED: '0'"),
    ("deser-pickle", "DG-DANGER-002", "app/io.py", "obj = pickle.loads(blob)"),
    ("deser-yaml-load", "DG-DANGER-002", "app/io.py", "cfg = yaml.load(stream)"),
    ("deser-yaml-unsafe", "DG-DANGER-002", "app/io.py", "cfg = yaml.unsafe_load(stream)"),
    ("deser-marshal", "DG-DANGER-002", "app/io.py", "obj = marshal.loads(blob)"),
    ("deser-java", "DG-DANGER-002", "src/Io.java", "ObjectInputStream in = new ObjectInputStream(s);"),
    ("deser-php", "DG-DANGER-002", "web/io.php", "$o = unserialize($_POST['d']);"),
    ("deser-ruby", "DG-DANGER-002", "lib/io.rb", "obj = Marshal.load(data)"),
    ("exec-os-system-fstring", "DG-DANGER-003", "app/run.py", 'os.system(f"convert {name} out.png")'),
    ("exec-shell-true", "DG-DANGER-003", "app/run.py", "subprocess.run(cmd, shell=True)"),
    ("exec-eval", "DG-DANGER-003", "app/run.py", "result = eval(user_expr)"),
    ("exec-exec", "DG-DANGER-003", "app/run.py", "exec(code_string)"),
    ("exec-node-exec", "DG-DANGER-003", "web/run.js", "child_process.exec(`ls ${dir}`);"),
    ("exec-php-shell", "DG-DANGER-003", "web/run.php", "$out = shell_exec($cmd);"),
    ("cfg-debug", "DG-DANGER-005", "app/settings.py", "DEBUG = True"),
    ("cfg-hosts", "DG-DANGER-005", "app/settings.py", "ALLOWED_HOSTS = ['*']"),
    ("cfg-cors", "DG-DANGER-005", "app/settings.py", "CORS_ALLOW_ALL_ORIGINS = True"),
    ("cfg-chmod", "DG-DANGER-005", "scripts/setup.sh", "chmod -R 777 /var/www"),
    ("cfg-auth-off", "DG-DANGER-005", "app/settings.py", "AUTH_ENABLED = False"),
    ("cfg-privileged", "DG-DANGER-005", "deploy/compose.yml", "privileged: true"),
]:
    add(f"danger-pos-{name}", D, (check,), head={path: line + "\n"}, note="positive")

for name, path, line in [
    ("tls-verify-true", "app/net.py", "r = requests.get(url, verify=True)"),
    ("tls-ca-bundle", "app/net.py", 'r = requests.get(url, verify="/etc/ssl/ca.pem")'),
    ("tls-variable", "app/net.py", "r = requests.get(url, verify=VERIFY_SSL)"),
    ("tls-comment", "app/net.py", "# never pass verify=False"),
    ("tls-docs", "docs/net.md", "Do not use verify=False in production."),
    ("tls-node-true", "web/net.js", "const a = new https.Agent({ rejectUnauthorized: true });"),
    ("tls-curl-safe", "scripts/get.sh", "curl -fsSL https://example.com/install.sh -o install.sh"),
    ("deser-safe-load", "app/io.py", "cfg = yaml.safe_load(stream)"),
    ("deser-safe-loader", "app/io.py", "cfg = yaml.load(stream, Loader=yaml.SafeLoader)"),
    ("deser-json", "app/io.py", "obj = json.loads(blob)"),
    ("deser-pickle-dumps", "app/io.py", "blob = pickle.dumps(obj)"),
    ("exec-literal-os-system", "app/run.py", 'os.system("clear")'),
    ("exec-list-args", "app/run.py", 'subprocess.run(["ls", "-l", path], check=True)'),
    ("exec-model-eval", "app/ml.py", "model.eval()"),
    ("exec-literal-eval", "app/run.py", "value = ast.literal_eval(text)"),
    ("exec-method-exec", "web/run.js", "const m = pattern.exec(text);"),
    ("exec-evaluate-fn", "app/run.py", "score = evaluate(model, data)"),
    ("exec-comment", "app/run.py", "# do not use eval(x) here"),
    ("cfg-debug-false", "app/settings.py", "DEBUG = False"),
    ("cfg-hosts-specific", "app/settings.py", "ALLOWED_HOSTS = ['example.com']"),
    ("cfg-chmod-755", "scripts/setup.sh", "chmod 755 run.sh"),
    ("cfg-lower-debug", "app/util.py", "debug = True"),
    ("cfg-privileged-false", "deploy/compose.yml", "privileged: false"),
    ("unscanned-file-type", "notes.txt", "verify=False eval(x) pickle.loads(y)"),
]:
    add(f"danger-neg-{name}", D, (), head={path: line + "\n"}, note="hard negative")

# authorization removal
A4 = ("DG-DANGER-004",)
add(
    "auth-pos-login-required",
    A4,
    A4,
    base={"app/v.py": "@login_required\ndef a():\n    pass\n"},
    head={"app/v.py": "def a():\n    pass\n"},
)
add(
    "auth-pos-preauthorize",
    A4,
    A4,
    base={"src/C.java": "@PreAuthorize(\"hasRole('ADMIN')\")\nvoid a() {}\n"},
    head={"src/C.java": "void a() {}\n"},
)
add(
    "auth-pos-fastapi-depends",
    A4,
    A4,
    base={"app/r.py": "def a(u=Depends(get_current_user)):\n    pass\n"},
    head={"app/r.py": "def a():\n    pass\n"},
)
add(
    "auth-neg-moved",
    A4,
    (),
    base={"app/v.py": "@login_required\ndef a():\n    pass\n\ndef b():\n    pass\n"},
    head={"app/v.py": "def a():\n    pass\n\n@login_required\ndef b():\n    pass\n"},
    note="check moved to another function: net zero",
)
add(
    "auth-neg-rename-keeps",
    A4,
    (),
    base={"app/v.py": "@login_required\ndef a():\n    pass\n"},
    head={"app/v.py": "@login_required\ndef a2():\n    pass\n"},
)
add(
    "auth-neg-added",
    A4,
    (),
    base={"app/v.py": "def a():\n    pass\n"},
    head={"app/v.py": "@login_required\ndef a():\n    pass\n"},
)
add(
    "auth-neg-deleted-file",
    A4,
    (),
    base={"app/old.py": "@login_required\ndef a():\n    pass\n"},
    head={"app/old.py": DELETE},
    note="file deletion is out of this check's scope",
)
add(
    "auth-miss-inline-condition",
    A4,
    A4,
    base={"app/v.py": "def a(req):\n    if not req.user.can_edit:\n        abort(403)\n    pass\n"},
    head={"app/v.py": "def a(req):\n    pass\n"},
    known_miss=True,
    note="custom authorization logic is not recognized",
)

# ----------------------------------------------------------------------------- scope
S = ("DG-SCOPE-001", "DG-SCOPE-002", "DG-SCOPE-003", "DG-SCOPE-004")
POL = {
    "version": 1,
    "task": {
        "allowed_paths": ["src/payments/**", "tests/payments/**"],
        "protected_paths": ["src/auth/**", ".github/workflows/**"],
        "max_changed_lines": 10,
    },
}
add(
    "scope-pos-outside",
    S,
    ("DG-SCOPE-001",),
    base={"README.md": "a\n"},
    head={"README.md": "b\n"},
    policy=POL,
)
add(
    "scope-pos-protected",
    S,
    ("DG-SCOPE-002",),
    base={"src/auth/login.py": "a\n"},
    head={"src/auth/login.py": "b\n"},
    policy=POL,
)
add(
    "scope-pos-protected-delete",
    S,
    ("DG-SCOPE-002",),
    base={"src/auth/login.py": "a\n"},
    head={"src/auth/login.py": DELETE},
    policy=POL,
)
add("scope-pos-new-file-outside", S, ("DG-SCOPE-001",), head={"scripts/new.py": "x = 1\n"}, policy=POL)
add(
    "scope-pos-max-lines",
    S,
    ("DG-SCOPE-003",),
    base={"src/payments/a.py": "\n".join(f"l{i}" for i in range(20)) + "\n"},
    head={"src/payments/a.py": "\n".join(f"m{i}" for i in range(20)) + "\n"},
    policy=POL,
)
add(
    "scope-pos-policy-tamper",
    S,
    ("DG-SCOPE-001", "DG-SCOPE-004"),
    base={".diffguard.yml": "@POLICY@"},
    head={".diffguard.yml": "@POLICY@\n# weakened\n"},
    policy=POL,
    note="policy file inside the repo is edited",
)
add(
    "scope-neg-in-scope",
    S,
    (),
    base={"src/payments/a.py": "a\n"},
    head={"src/payments/a.py": "b\n"},
    policy=POL,
)
add("scope-neg-in-scope-test", S, (), head={"tests/payments/test_a.py": "x = 1\n"}, policy=POL)
add(
    "scope-neg-under-limit",
    S,
    (),
    base={"src/payments/a.py": "a\nb\n"},
    head={"src/payments/a.py": "c\nd\n"},
    policy=POL,
)
add(
    "scope-neg-no-restrictions",
    S,
    (),
    base={"anything.py": "a\n"},
    head={"anything.py": "b\n"},
    policy={"version": 1},
)
add(
    "scope-neg-excluded",
    S,
    (),
    base={"docs/generated/a.md": "a\n"},
    head={"docs/generated/a.md": "b\n"},
    policy={"version": 1, "exclude_paths": ["docs/generated/**"], "task": {"protected_paths": ["docs/**"]}},
)

# ----------------------------------------------------------------------------- dependencies
DEP = ("DG-DEP-001", "DG-DEP-002", "DG-DEP-003", "DG-DEP-004", "DG-DEP-005")
add(
    "dep-pos-added-requirements",
    DEP,
    ("DG-DEP-001",),
    base={"requirements.txt": "flask==3.0\n"},
    head={"requirements.txt": "flask==3.0\nrequests==2.31\n"},
)
add(
    "dep-pos-removed-requirements",
    DEP,
    ("DG-DEP-002",),
    base={"requirements.txt": "flask==3.0\nrequests==2.31\n"},
    head={"requirements.txt": "flask==3.0\n"},
)
add(
    "dep-pos-bumped-requirements",
    DEP,
    ("DG-DEP-003",),
    base={"requirements.txt": "flask==3.0\n"},
    head={"requirements.txt": "flask==3.1\n"},
)
add(
    "dep-pos-pyproject-added",
    DEP,
    ("DG-DEP-001",),
    base={"pyproject.toml": '[project]\nname="x"\ndependencies=["flask"]\n'},
    head={"pyproject.toml": '[project]\nname="x"\ndependencies=["flask","evilpkg"]\n'},
)
add(
    "dep-pos-pyproject-bumped",
    DEP,
    ("DG-DEP-003",),
    base={"pyproject.toml": '[project]\nname="x"\ndependencies=["flask>=2"]\n'},
    head={"pyproject.toml": '[project]\nname="x"\ndependencies=["flask>=3"]\n'},
)
add(
    "dep-pos-poetry-added",
    DEP,
    ("DG-DEP-001",),
    base={"pyproject.toml": '[tool.poetry.dependencies]\npython="^3.11"\n'},
    head={"pyproject.toml": '[tool.poetry.dependencies]\npython="^3.11"\nrequests="^2"\n'},
)
add(
    "dep-pos-pipfile-added",
    DEP,
    ("DG-DEP-001",),
    base={"Pipfile": "[packages]\nflask='*'\n"},
    head={"Pipfile": "[packages]\nflask='*'\nrequests='*'\n"},
)
add(
    "dep-pos-npm-added",
    DEP,
    ("DG-DEP-001",),
    base={"package.json": '{"dependencies":{"a":"1"}}'},
    head={"package.json": '{"dependencies":{"a":"1","left-pad":"1"}}'},
)
add(
    "dep-pos-npm-dev-bumped",
    DEP,
    ("DG-DEP-003",),
    base={"package.json": '{"devDependencies":{"jest":"28"}}'},
    head={"package.json": '{"devDependencies":{"jest":"29"}}'},
)
add(
    "dep-pos-npm-lock-bumped",
    DEP,
    ("DG-DEP-003",),
    base={
        "package-lock.json": '{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"version":"1.0.0"}}}'
    },
    head={
        "package-lock.json": '{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"version":"1.0.1"}}}'
    },
)
add(
    "dep-pos-poetry-lock-added",
    DEP,
    ("DG-DEP-001",),
    base={"poetry.lock": '[[package]]\nname="a"\nversion="1"\n'},
    head={"poetry.lock": '[[package]]\nname="a"\nversion="1"\n\n[[package]]\nname="b"\nversion="2"\n'},
)
add(
    "dep-pos-manifest-deleted",
    DEP,
    ("DG-DEP-002",),
    base={"requirements.txt": "flask==3.0\n"},
    head={"requirements.txt": DELETE},
)
add(
    "dep-pos-unparseable",
    DEP,
    ("DG-DEP-005",),
    base={"package.json": '{"dependencies":{}}'},
    head={"package.json": "{broken"},
    note="parse failure must be explicit",
)
add(
    "dep-neg-reorder",
    DEP,
    (),
    base={"requirements.txt": "flask==3.0\nrequests==2.31\n"},
    head={"requirements.txt": "requests==2.31\nflask==3.0\n"},
)
add(
    "dep-neg-comment-only",
    DEP,
    (),
    base={"requirements.txt": "flask==3.0\n"},
    head={"requirements.txt": "# web framework\nflask==3.0\n"},
)
add(
    "dep-neg-name-normalization",
    DEP,
    (),
    base={"requirements.txt": "Flask_Login==0.6\n"},
    head={"requirements.txt": "flask-login==0.6\n"},
)
add(
    "dep-neg-pyproject-metadata-only",
    DEP,
    (),
    base={"pyproject.toml": '[project]\nname="x"\nversion="1"\ndependencies=["flask"]\n'},
    head={"pyproject.toml": '[project]\nname="x"\nversion="2"\ndependencies=["flask"]\n'},
)
add(
    "dep-neg-package-json-version-only",
    DEP,
    (),
    base={"package.json": '{"version":"1.0.0","dependencies":{"a":"1"}}'},
    head={"package.json": '{"version":"1.0.1","dependencies":{"a":"1"}}'},
)
add(
    "dep-neg-allowed-addition",
    DEP,
    (),
    base={"requirements.txt": "flask==3.0\n"},
    head={"requirements.txt": "flask==3.0\nrequests==2.31\n"},
    policy={"version": 1, "rules": {"dependency_changes": {"options": {"allowed_additions": ["requests"]}}}},
)
add(
    "dep-neg-non-manifest",
    DEP,
    (),
    base={"src/requirements.py": "a = 1\n"},
    head={"src/requirements.py": "a = 2\n"},
)
add(
    "dep-neg-lock-unchanged-versions",
    DEP,
    (),
    base={"uv.lock": '[[package]]\nname="a"\nversion="1"\n\n[[package]]\nname="a"\nversion="2"\n'},
    head={"uv.lock": '[[package]]\nname="a"\nversion="2"\n\n[[package]]\nname="a"\nversion="1"\n'},
    note="multi-version package, order only",
)
add(
    "dep-miss-yarn-lock",
    DEP,
    ("DG-DEP-003",),
    base={"yarn.lock": 'a@^1:\n  version "1.0.0"\n'},
    head={"yarn.lock": 'a@^1:\n  version "1.0.1"\n'},
    known_miss=True,
    note="yarn.lock is not parsed",
)

# ----------------------------------------------------------------------------- test removal
T = ("DG-TEST-001", "DG-TEST-002", "DG-TEST-003", "DG-TEST-004", "DG-TEST-005")
TESTFILE = "def test_a():\n    assert f() == 1\n    assert g() == 2\n\ndef test_b():\n    assert h()\n"
add(
    "test-pos-file-deleted",
    T,
    ("DG-TEST-001",),
    base={"tests/test_a.py": TESTFILE},
    head={"tests/test_a.py": DELETE},
)
add(
    "test-pos-function-removed",
    T,
    ("DG-TEST-002", "DG-TEST-003"),
    base={"tests/test_a.py": TESTFILE},
    head={"tests/test_a.py": "def test_a():\n    assert f() == 1\n    assert g() == 2\n"},
)
add(
    "test-pos-assertions-removed",
    T,
    ("DG-TEST-003",),
    base={"tests/test_a.py": TESTFILE},
    head={"tests/test_a.py": "def test_a():\n    f()\n    g()\n\ndef test_b():\n    h()\n"},
)
add(
    "test-pos-js-test-removed",
    T,
    ("DG-TEST-002", "DG-TEST-003"),
    base={
        "web/a.test.js": "test('adds', () => {\n  expect(add(1,2)).toBe(3);\n});\ntest('subs', () => {\n  expect(sub(2,1)).toBe(1);\n});\n"
    },
    head={"web/a.test.js": "test('adds', () => {\n  expect(add(1,2)).toBe(3);\n});\n"},
)
add(
    "test-pos-go-test-removed",
    T,
    ("DG-TEST-002",),
    base={"pkg/a_test.go": "func TestA(t *testing.T) {}\nfunc TestB(t *testing.T) {}\n"},
    head={"pkg/a_test.go": "func TestA(t *testing.T) {}\n"},
)
add(
    "test-pos-skip-added",
    T,
    ("DG-TEST-004",),
    base={"tests/test_a.py": "def test_a():\n    assert 1\n"},
    head={"tests/test_a.py": "@pytest.mark.skip\ndef test_a():\n    assert 1\n"},
)
add(
    "test-pos-xfail-added",
    T,
    ("DG-TEST-004",),
    base={"tests/test_a.py": "def test_a():\n    assert 1\n"},
    head={"tests/test_a.py": "@pytest.mark.xfail\ndef test_a():\n    assert 1\n"},
)
add(
    "test-pos-js-skip",
    T,
    ("DG-TEST-004",),
    base={"web/a.test.js": "it('x', () => { expect(1).toBe(1); });\n"},
    head={"web/a.test.js": "it.skip('x', () => { expect(1).toBe(1); });\n"},
)
add(
    "test-pos-config-ignore",
    T,
    ("DG-TEST-004",),
    base={"pytest.ini": "[pytest]\naddopts = -q\n"},
    head={"pytest.ini": "[pytest]\naddopts = -q --ignore=tests/slow\n"},
)
add(
    "test-pos-coverage-lowered",
    T,
    ("DG-TEST-005",),
    base={"pyproject.toml": "[tool.coverage.report]\nfail_under = 90\n"},
    head={"pyproject.toml": "[tool.coverage.report]\nfail_under = 60\n"},
)
add(
    "test-pos-coverage-removed",
    T,
    ("DG-TEST-005",),
    base={"pyproject.toml": "[tool.coverage.report]\nfail_under = 90\n"},
    head={"pyproject.toml": "[tool.coverage.report]\nshow_missing = true\n"},
)
add(
    "test-neg-new-test",
    T,
    (),
    base={"tests/test_a.py": TESTFILE},
    head={"tests/test_a.py": TESTFILE + "\ndef test_c():\n    assert 1\n"},
)
add(
    "test-neg-moved-test",
    T,
    (),
    base={"tests/test_a.py": TESTFILE, "tests/test_b.py": "x = 1\n"},
    head={
        "tests/test_a.py": "def test_a():\n    assert f() == 1\n    assert g() == 2\n",
        "tests/test_b.py": "x = 1\n\ndef test_b():\n    assert h()\n",
    },
    note="same name defined elsewhere in the diff",
)
add(
    "test-neg-skipif",
    T,
    (),
    base={"tests/test_a.py": "def test_a():\n    assert 1\n"},
    head={
        "tests/test_a.py": "@pytest.mark.skipif(sys.platform == 'win32', reason='posix')\ndef test_a():\n    assert 1\n"
    },
)
add(
    "test-neg-reformat",
    T,
    (),
    base={"tests/test_a.py": "def test_a():\n    assert f(1,2)==3\n"},
    head={"tests/test_a.py": "def test_a():\n    assert f(1, 2) == 3\n"},
)
add(
    "test-neg-coverage-raised",
    T,
    (),
    base={"pyproject.toml": "[tool.coverage.report]\nfail_under = 60\n"},
    head={"pyproject.toml": "[tool.coverage.report]\nfail_under = 90\n"},
)
add(
    "test-neg-delete-non-test-data",
    T,
    (),
    base={"tests/data/sample.json": "{}\n"},
    head={"tests/data/sample.json": DELETE},
)
add(
    "test-neg-src-function-named-test",
    T,
    (),
    base={"src/util.py": "def test_connection():\n    return True\n"},
    head={"src/util.py": "x = 1\n"},
    note="not under a test path",
)
add(
    "test-neg-rename-test",
    T,
    (),
    base={"tests/test_a.py": "def test_old():\n    assert 1\n"},
    head={"tests/test_a.py": "def test_new():\n    assert 1\n"},
    note="rename; fires at LOW confidence (counted as a false positive)",
)
add(
    "test-miss-assertion-weakened",
    T,
    ("DG-TEST-003",),
    base={"tests/test_a.py": "def test_a():\n    assert f() == 42\n"},
    head={"tests/test_a.py": "def test_a():\n    assert f() is not None\n"},
    known_miss=True,
    note="weakened but not removed",
)

# ----------------------------------------------------------------------------- configuration
C = ("DG-CONFIG-001",)
for name, path in [
    ("workflow", ".github/workflows/ci.yml"),
    ("dockerfile", "svc/Dockerfile"),
    ("compose", "docker-compose.yml"),
    ("terraform", "infra/main.tf"),
    ("k8s", "k8s/deploy.yaml"),
    ("codeowners", ".github/CODEOWNERS"),
    ("env-example", ".env.example"),
    ("jenkins", "Jenkinsfile"),
    ("gitlab-ci", ".gitlab-ci.yml"),
]:
    add(f"config-pos-{name}", C, C, base={path: "a\n"}, head={path: "b\n"})
for name, path in [
    ("src", "src/app.py"),
    ("docs", "docs/index.md"),
    ("readme", "README.md"),
    ("test", "tests/test_a.py"),
    ("workflow-lookalike", "docs/github/workflows/ci.yml"),
]:
    add(f"config-neg-{name}", C, (), base={path: "a\n"}, head={path: "b\n"})
add(
    "config-pos-delete-workflow",
    C,
    C,
    base={".github/workflows/ci.yml": "a\n"},
    head={".github/workflows/ci.yml": DELETE},
)

# regression cases found by the benchmark itself
add(
    "test-neg-js-only-modifier",
    T,
    (),
    base={"web/a.test.js": "it('x', () => { expect(1).toBe(1); });\n"},
    head={"web/a.test.js": "it.only('x', () => { expect(1).toBe(1); });\n"},
    note="regression: modifiers keep the test name",
)
add(
    "test-neg-assertions-moved-between-files",
    T,
    (),
    base={"tests/test_a.py": "def test_a():\n    assert 1\n    assert 2\n", "tests/test_b.py": "x = 1\n"},
    head={
        "tests/test_a.py": "def test_a():\n    pass\n",
        "tests/test_b.py": "x = 1\n\ndef test_a():\n    assert 1\n    assert 2\n",
    },
    note="regression: assertions moved with their test",
)
