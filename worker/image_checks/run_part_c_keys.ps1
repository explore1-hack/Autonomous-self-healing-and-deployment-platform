# Prints extra key details (Title, Code masking, CauseMetadata) from a real Trivy run. No secret values are stored.
$ak2 = 'AKIA' + 'ZZ7QXMNP4HHRFWLK'
$flags = '--network none --user 10001 --read-only --tmpfs /work:size=512m,uid=10001,gid=10001,mode=0700 --memory 2g --cpus 1 --pids-limit 256 --cap-drop ALL --security-opt no-new-privileges:true'
$script = @'
mkdir -p -m 0700 /work/tmp /work/home /work/cache /work/config /work/fixture
printf 'django==2.2.0\n' > /work/fixture/requirements.txt
printf 'AWS_ACCESS_KEY_ID = "@@AK2@@"\n' > /work/fixture/config2.py
printf 'FROM ubuntu:latest\n' > /work/fixture/Dockerfile
trivy fs --cache-dir /opt/trivy-db --cache-backend memory --skip-db-update --skip-java-db-update --skip-check-update --offline-scan --scanners vuln,secret,misconfig --format json --quiet --disable-telemetry --skip-version-check --no-progress --output /work/trivy.json /work/fixture
cat > /work/k.py <<'PYEOF'
import json
d = json.load(open("/work/trivy.json"))
for r in d["Results"]:
    print("Target", r["Target"])
    for v in r.get("Vulnerabilities", [])[:1]:
        print("VULN keys", sorted(v.keys())); print("Title:", repr(v.get("Title"))[:80], "| PkgPath:", v.get("PkgPath"))
    for s in r.get("Secrets", [])[:1]:
        print("SECRET Code:", json.dumps(s["Code"])[:500])
    for m in r.get("Misconfigurations", [])[:1]:
        print("MISCONF CauseMetadata:", json.dumps(m["CauseMetadata"])[:400]); print("Status/Type/Namespace:", m["Status"], m["Type"], m["Namespace"])
PYEOF
python3 /work/k.py
'@.Replace('@@AK2@@', $ak2).Replace("`r", "")
$b = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($script))
$a = @('run', '--rm') + ($flags -split ' ') + @('--entrypoint', 'sh', 'scanner-worker:dev', '-c', "echo $b | base64 -d > /work/run.sh; sh /work/run.sh 2>&1")
$out = (& docker @a 2>&1 | ForEach-Object { "$_" }) -join "`n"
$out = $out.Replace($ak2, '<redacted>')
[IO.File]::WriteAllText("$PSScriptRoot\14a_trivy_key_details.txt", $out)
$out
