# Part C runner. Fixture is written INSIDE the container; secret parts are joined at runtime.
$ak = 'AKIA' + 'IOSFODNN7EXAMPLE'
$sk = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCY' + 'EXAMPLEKEY'
$ak2 = 'AKIA' + 'ZZ7QXMNP4HHRFWLK'
$flags = '--network none --user 10001 --read-only --tmpfs /work:size=512m,uid=10001,gid=10001,mode=0700 --memory 2g --cpus 1 --pids-limit 256 --cap-drop ALL --security-opt no-new-privileges:true'

$fixture = @'
mkdir -p -m 0700 /work/tmp /work/home /work/cache /work/config /work/fixture
printf 'django==2.2.0\nrequests==2.19.0\n' > /work/fixture/requirements.txt
printf 'AWS_ACCESS_KEY_ID = "@@AK@@"\naws_secret_access_key = "@@SK@@"\n' > /work/fixture/config.py
printf 'AWS_ACCESS_KEY_ID = "@@AK2@@"\n' > /work/fixture/config2.py
printf 'FROM ubuntu:latest\nRUN echo hi\n' > /work/fixture/Dockerfile
cat > /work/fixture/app.py <<'PYEOF'
import hashlib
import sqlite3
password = "hunter2hunter2"
def run(cursor, user_input, name):
    cursor.execute("SELECT * FROM users WHERE name = '%s'" % name)
    eval(user_input)
    return hashlib.md5(user_input.encode()).hexdigest()
PYEOF
cat > /work/sum.py <<'PYEOF'
import json, sys, collections
d = json.load(open(sys.argv[1]))
ak = sys.argv[2]
raw = open(sys.argv[1]).read()
print("secret_value_present_in_output:", ak in raw, sys.argv[3] in raw)
if "Results" in d:
    print("top-level keys:", sorted(d.keys()))
    for r in d["Results"]:
        print("RESULT", {k: r.get(k) for k in ("Target","Class","Type")}, "keys=", sorted(r.keys()))
        for v in r.get("Vulnerabilities", []):
            print("  VULN", v.get("VulnerabilityID"), v.get("PkgName"), v.get("InstalledVersion"), v.get("FixedVersion"), v.get("Severity"))
        for s in r.get("Secrets", []):
            print("  SECRET keys=", sorted(s.keys()), s.get("RuleID"), s.get("Category"), s.get("Severity"), s.get("Title"), s.get("StartLine"), s.get("EndLine"), "Match=", s.get("Match","<absent>").replace(ak, "<redacted>"))
        for m in r.get("Misconfigurations", []):
            cm = m.get("CauseMetadata", {})
            print("  MISCONF keys=", sorted(m.keys()), m.get("ID"), m.get("AVDID"), m.get("Severity"), m.get("Title"), "|", m.get("Message"), "| cause", cm.get("StartLine"), cm.get("EndLine"))
else:
    print("top-level keys:", sorted(d.keys()))
    print("rule-less results:", len(d.get("results", [])), "errors:", len(d.get("errors", [])))
    c = collections.Counter(r["check_id"] for r in d.get("results", []))
    for k, v in sorted(c.items()): print("  ", k, v)
    for r in d.get("results", [])[:1]:
        print("first result keys:", sorted(r.keys()), "extra keys:", sorted(r["extra"].keys()))
        print("path:", r["path"], "start:", r["start"], "severity:", r["extra"].get("severity"))
        print("message:", r["extra"].get("message"))
    for r in d.get("results", []):
        print("  LINES", r["check_id"], r["path"], r["start"]["line"], repr(r["extra"].get("lines","")).replace(ak, "<redacted>"))
    for e in d.get("errors", []): print("  ERROR", json.dumps(e)[:300])
    print("paths:", d.get("paths", {}).get("scanned"))
PYEOF
'@
$fixture = $fixture.Replace('@@AK@@', $ak).Replace('@@AK2@@', $ak2).Replace('@@SK@@', $sk).Replace("`r", "")

function B64($s) { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($s)) }
function Redact($t) { $t.Replace($ak2, '<redacted>').Replace($ak, '<redacted>').Replace($sk, '<redacted>') }

function RunScript($body, $extra, $name) {
  $b = B64 ($fixture + "`n" + $body)
  $a = @('run') + $extra + ($flags -split ' ') + @('--entrypoint', 'sh', 'scanner-worker:dev', '-c', "echo $b | base64 -d > /work/run.sh; sh /work/run.sh 2>&1")
  & docker @a 2>&1 | ForEach-Object { "$_" }
}

$trivy = 'trivy fs --cache-dir CACHE --cache-backend memory --skip-db-update --skip-java-db-update --skip-check-update --offline-scan --scanners vuln,secret,misconfig --format json --quiet --disable-telemetry --skip-version-check --no-progress --output /work/trivy.json /work/fixture 2>/work/trivy.err'
$trivyTail = @'
echo "trivy_exit=$?"
echo "--- stderr ---"; cat /work/trivy.err
echo "--- summary ---"; python3 /work/sum.py /work/trivy.json @@AK@@ @@AK2@@
echo "--- db writes check ---"; find /opt/trivy-db -newer /work/fixture/app.py 2>&1 | head
'@.Replace('@@AK@@', $ak).Replace('@@AK2@@', $ak2)

$mode = $args[0]
if ($mode -eq 'P' -or $mode -eq 'F1') {
  $pre = ''; $cache = '/opt/trivy-db'
  if ($mode -eq 'F1') { $pre = "mkdir -p /work/trivy-cache && ln -s /opt/trivy-db/db /work/trivy-cache/db`n"; $cache = '/work/trivy-cache' }
  $body = $pre + $trivy.Replace('CACHE', $cache) + "`n" + $trivyTail
  $out = RunScript $body @() $mode
  $f = if ($mode -eq 'P') { '11_trivy_offline_P.txt' } else { '11b_trivy_offline_F1.txt' }
  [IO.File]::WriteAllText("$PSScriptRoot\$f", (Redact ($out -join "`n")))
  $out | ForEach-Object { Redact $_ }
}
if ($mode -eq 'S') {
  $body = @'
semgrep scan --config /opt/semgrep-rules --metrics=off --disable-version-check --json --timeout 10 --no-git-ignore --output /work/semgrep.json /work/fixture 2>/work/sg.err
echo "semgrep_exit=$?"
echo "--- stderr ---"; cat /work/sg.err
echo "--- summary ---"; python3 /work/sum.py /work/semgrep.json @@AK@@ @@AK2@@
echo "rule files: $(ls /opt/semgrep-rules | wc -l)"
'@.Replace('@@AK@@', $ak).Replace('@@AK2@@', $ak2).Replace("`r", "")
  $out = RunScript $body @() 'S'
  [IO.File]::WriteAllText("$PSScriptRoot\12_semgrep_offline.txt", (Redact ($out -join "`n")))
  $out | ForEach-Object { Redact $_ }
}
if ($mode -eq 'M') {
  $body = ($trivy.Replace('CACHE', '/opt/trivy-db') + "`necho trivy_exit=`$?`nsleep 6`n").Replace("`r", "")
  $b = B64 ($fixture + "`n" + $body)
  docker rm -f c13mem 2>&1 | Out-Null
  $a = @('run', '-d', '--name', 'c13mem') + ($flags -split ' ') + @('--entrypoint', 'sh', 'scanner-worker:dev', '-c', "echo $b | base64 -d > /work/run.sh; sh /work/run.sh 2>&1")
  & docker @a | Out-Null
  $o = @()
  1..6 | ForEach-Object { $o += (& docker stats --no-stream --format '{{.Name}} mem={{.MemUsage}} pct={{.MemPerc}} cpu={{.CPUPerc}}' c13mem 2>&1 | ForEach-Object { "$_" }); Start-Sleep -Milliseconds 300 }
  $o += '--- logs ---'
  $o += (& docker logs c13mem 2>&1 | ForEach-Object { "$_" })
  docker rm -f c13mem | Out-Null
  [IO.File]::WriteAllText("$PSScriptRoot\13_memory.txt", ($o -join "`n"))
  $o
}
