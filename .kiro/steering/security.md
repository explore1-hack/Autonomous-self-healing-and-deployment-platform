Scanned code never runs outside a sandbox container.
Sandboxes get CPU and memory limits and no network where possible.
Never mount the Docker socket into the backend.
Secrets only in .env, never committed.
Only GitHub repo URLs are accepted.
The cloud responder acts only on resources tagged for this project.