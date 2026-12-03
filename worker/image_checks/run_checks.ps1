$mk = "mkdir -p -m 0700 /work/tmp /work/home /work/cache /work/config"
function Run($n, $cmd) {
  $f = "worker\image_checks\$n.txt"
  $inner = "{ $mk && $cmd; echo exit=`$?; } 2>&1"
  $out = & docker run --rm --network none --user 10001 --read-only --tmpfs "/work:size=512m,uid=10001,gid=10001,mode=0700" --entrypoint sh scanner-worker:dev -c $inner 2>&1
  [IO.File]::WriteAllText("$PWD\$f", (($out | ForEach-Object { "$_" }) -join "`n"))
}
$t = "--cache-dir --cache-backend --skip-db-update --skip-java-db-update --skip-check-update --offline-scan --scanners --format --quiet --disable-telemetry --skip-version-check --no-progress"
$s = "--max-target-bytes --timeout --no-git-ignore --jobs --metrics --disable-version-check --json"
$loop = 'for f in FLAGS; do if grep -q -e "$f" /work/h.txt; then echo FOUND $f; else echo MISSING $f; fi; done'
Run "01_semgrep_version" "semgrep --version"
Run "02_trivy_version" "trivy --version"
Run "03_git_version" "git --version"
Run "04_semgrep_validate" "semgrep --validate --config /opt/semgrep-rules --metrics=off --disable-version-check"
Run "05_trivy_fs_flags" ("trivy fs --help > /work/h.txt 2>&1; cat /work/h.txt; " + $loop.Replace("FLAGS", $t))
Run "06_semgrep_scan_flags" ("semgrep scan --help > /work/h.txt 2>&1; cat /work/h.txt; " + $loop.Replace("FLAGS", $s))
Run "07_git_protocol" "git -c protocol.allow=never -c protocol.https.allow=always clone -- file:///nonexistent /work/x"
Run "08_trivy_db" "du -sm /opt/trivy-db /opt/trivy-db/db; ls -la /opt/trivy-db/db; cat /opt/trivy-db/db/metadata.json"
Run "09_python_id_ro" 'python3 --version; id; touch /opt/trivy-db/x; echo touch_db_exit=$?; touch /x; echo touch_root_exit=$?; touch /work/ok && echo work-writable'
$sz = & docker image inspect scanner-worker:dev --format "{{.Size}}"
$mb = [math]::Round([double]$sz / 1MB, 1)
$o = @("bytes=$sz", "MB(MiB)=$mb", "MB(decimal)=$([math]::Round([double]$sz/1e6,1))") + (& docker images scanner-worker:dev)
$o | Out-File -Encoding utf8 worker\image_checks\10_image_size.txt

