# Palisade Forged developer entry points. `make help` lists targets.
SHELL := /bin/bash
.DEFAULT_GOAL := help
GITLEAKS_IMAGE := ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f

.PHONY: help env env-check dev down logs clean migrate smoke verify-hardening create-tenant create-admin \
        verify-audit refresh-intel rotate-keys new-key backup restore upgrade-db db-guard image-freshness permissions-matrix install test \
        wazuh wazuh-login wazuh-status wazuh-down wazuh-destroy smoke-wazuh book \
        greenbone greenbone-login greenbone-wait greenbone-scan greenbone-status greenbone-down \
        labs-storage labs-storage-internal labs-storage-status ssd-check ssd-eject ssd-mount ssd-stable-mode \
        greenbone-destroy smoke-greenbone demo-poam scan-key scan-login \
        test-backend test-frontend lint typecheck security secrets-scan lock-backend precommit check

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  %-16s %s\n", $$1, $$2}'

env: ## Create .env from .env.example, each CHANGE_ME replaced by its own random secret
	@test ! -f .env || { echo ".env already exists; leaving it untouched"; exit 0; }; \
	umask 077; cp .env.example .env; \
	while grep -q 'CHANGE_ME_FERNET_[A-Za-z0-9_]*' .env; do \
	  sed -i.bak "0,/CHANGE_ME_FERNET_[A-Za-z0-9_]*/s//$$(openssl rand -base64 32 | tr '+/' '-_')/" .env && rm -f .env.bak; \
	done; \
	while grep -q 'CHANGE_ME_[A-Za-z0-9_]*' .env; do \
	  sed -i.bak "0,/CHANGE_ME_[A-Za-z0-9_]*/s//$$(openssl rand -hex 24)/" .env && rm -f .env.bak; \
	done; \
	echo "Created .env (mode 600) with random local secrets"

env-check: # Refuse to start with a .env from an older slice (missing required secrets)
	@for key in $$(grep -o '^[A-Z_]*=CHANGE_ME' .env.example | cut -d= -f1); do \
	  grep -q "^$$key=" .env || { \
	    echo "Your .env is missing $$key (it predates the current slice)."; \
	    echo "Regenerate it:  make clean && mv .env .env.bak && make env && make dev"; \
	    exit 1; }; \
	done

dev: env env-check db-guard ## Build and start the local stack (web :8080, api :8000)
	@docker compose up --build -d || { ./scripts/diagnose-startup.sh; exit 1; }
	@web=$$(sed -n 's/^PALISADE_WEB_PORT=//p' .env); api=$$(sed -n 's/^PALISADE_API_PORT=//p' .env); \
	echo "Palisade Forged:  http://localhost:$${web:-8080}   API health: http://localhost:$${api:-8000}/api/v1/health"

down: ## Stop the local stack
	docker compose down

logs: ## Follow structured logs
	docker compose logs -f migrate api web

clean: ## Stop the stack and delete local volumes (destroys local DB data)
	docker compose down -v

migrate: ## Apply new database migrations to the running stack
	docker compose run --rm migrate

create-tenant: ## Provision a tenant (runs as the schema owner): make create-tenant SLUG=acme NAME="Acme Corp"
	@test -n "$(SLUG)" -a -n "$(NAME)" || { echo 'Usage: make create-tenant SLUG=acme NAME="Acme Corp"'; exit 2; }
	docker compose run --rm migrate python -m app.cli create-tenant --slug "$(SLUG)" --name "$(NAME)"

create-admin: ## Create an ADMINISTRATOR with a one-time password: make create-admin EMAIL=you@example.com [TENANT=lab]
	@test -n "$(EMAIL)" || { echo "Usage: make create-admin EMAIL=you@example.com [TENANT=lab]"; exit 2; }
	docker compose exec api python -m app.cli create-admin --email "$(EMAIL)" --tenant "$(or $(TENANT),lab)"

verify-audit: ## Verify every tenant's audit log hash chain
	docker compose exec api python -m app.cli verify-audit

refresh-intel: ## Read CISA KEV, CISA Vulnrichment and FIRST EPSS now, then every deadline (FORCE=1: every feed)
	docker compose exec api python -m app.cli refresh-intel $(if $(FORCE),--force,)

rotate-keys: ## Re-encrypt MFA secrets and credentials under the current key (CHECK=1: report only)
	docker compose exec api python -m app.cli rotate-keys $(if $(CHECK),--check,)

new-key: ## Print a new encryption key for a rotation (docs/runbooks/key-rotation.md)
	@docker compose exec api python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"

backup: ## Encrypted database backup into backups/ (docs/runbooks/backup-restore.md)
	./scripts/backup.sh

restore: ## REPLACE the database with a backup: make restore FILE=backups/palisade-<time>.dump.gpg
	./scripts/restore.sh "$(FILE)"

upgrade-db: ## Move the database from PostgreSQL 17 to 18: backup, restore, verify (docs/runbooks/database-upgrade.md)
	./scripts/upgrade-db.sh

db-guard: # Refuse to start on an empty PostgreSQL 18 volume while the data is still on 17
	@./scripts/db-guard.sh

image-freshness: ## Report pinned base images whose tag has moved on (security rebuilds)
	./scripts/image-freshness.sh

permissions-matrix: ## Regenerate docs/security/permission-matrix.md from the code
	cd backend && python -m app.security.permissions > ../docs/security/permission-matrix.md

smoke: ## End-to-end smoke tests of the running stack (make dev first)
	./scripts/smoke.sh
	python3 scripts/smoke-auth.py

wazuh: ## Start the official Wazuh single-node lab beside the stack (~4 GB RAM; docs/runbooks/wazuh-lab.md)
	./scripts/wazuh.sh up

wazuh-login: ## Print the Wazuh address, login and certificate fingerprint to enter in Palisade Forged
	./scripts/wazuh.sh login

wazuh-status: ## Show the Wazuh lab's containers
	./scripts/wazuh.sh status

wazuh-down: ## Stop the Wazuh lab (its data is kept)
	./scripts/wazuh.sh down

wazuh-destroy: ## Stop the Wazuh lab and delete its data, certificates and lab passwords
	./scripts/wazuh.sh destroy

smoke-wazuh: ## End to end against the Wazuh lab: register, pin, sign in, sync (make dev and make wazuh first)
	python3 scripts/smoke-wazuh.py

greenbone: ## Start Greenbone (OpenVAS) beside the stack (~4 GB RAM, ~50 GB disk on a first start; docs/runbooks/greenbone-lab.md)
	./scripts/greenbone.sh up

greenbone-login: ## Print the Greenbone address, login and certificate fingerprint to enter in Palisade Forged
	./scripts/greenbone.sh login

greenbone-wait: ## Wait until Greenbone's feed has loaded (a first start takes 30 minutes to several hours, depending on the disk)
	./scripts/greenbone.sh wait

greenbone-scan: ## Scan Palisade's tools network with Greenbone (waits for the feed on a first start)
	./scripts/greenbone.sh scan

greenbone-status: ## Show Greenbone's containers and its scans' progress
	./scripts/greenbone.sh status

greenbone-down: ## Stop Greenbone (its data and feed are kept)
	./scripts/greenbone.sh down

greenbone-destroy: ## Stop Greenbone and delete its data, feed, certificate and lab passwords
	./scripts/greenbone.sh destroy

scan-key: ## Give the worker its own key for Greenbone's scan-only login (adds PALISADE_SCAN_CREDENTIAL_KEY to .env; ADR-0023)
	@test -f .env || { echo "Run make env first"; exit 2; }
	@if grep -q '^PALISADE_SCAN_CREDENTIAL_KEY=.' .env; then echo "The worker already has a scan key."; else \
	  umask 077; sed -i.bak '/^PALISADE_SCAN_CREDENTIAL_KEY=/d' .env && rm -f .env.bak; \
	  echo "PALISADE_SCAN_CREDENTIAL_KEY=$$(openssl rand -base64 32 | tr '+/' '-_')" >>.env; \
	  echo "Added the worker's scan key to .env. Restart the worker: docker compose up -d worker"; fi

scan-login: ## Store Greenbone's scan-only login, for the worker only: make scan-login INTEGRATION="Greenbone" [TENANT=lab] (lab: from make greenbone)
	@test -n "$(INTEGRATION)" || { echo 'Usage: make scan-login INTEGRATION="Greenbone" [TENANT=lab]'; exit 2; }
	@./scripts/greenbone.sh scanner-login | docker compose exec -T worker python -m app.cli set-scan-login --tenant "$(or $(TENANT),lab)" --integration "$(INTEGRATION)"

labs-storage: ## Keep the labs' data on another disk, e.g. DIR=/mnt/evo/palisade-labs (moves and checks it; docs/runbooks/lab-storage.md)
	./scripts/lab-storage.sh use "$(DIR)"

labs-storage-internal: ## Move the labs' data back into Docker's own volumes on the internal disk
	./scripts/lab-storage.sh internal

labs-storage-status: ## Where the labs keep their data, and how much
	./scripts/lab-storage.sh status

ssd-check: ## Is anything using the labs' disk? Says whether it is safe to unplug
	@./scripts/lab-storage.sh check || true # the verdict is the output; scripts call the script for its exit code

ssd-eject: ## Stop the labs using the labs' disk, unmount it and power it off
	./scripts/lab-storage.sh eject

ssd-mount: ## Mount the labs' disk again after plugging it back in
	./scripts/lab-storage.sh mount

ssd-stable-mode: ## Put the labs' USB disk adapter in the stable mode (disk unmounted; docs/runbooks/lab-storage.md)
	./scripts/lab-storage.sh stable

demo-poam: ## Mock data for the OSCAL POA&M: a throwaway tenant filled from SIMULATED tools, with exceptions; saves a POA&M to lab/demo/ (make dev first)
	python3 scripts/demo-poam.py

smoke-greenbone: ## End to end against Greenbone: register, pin, sign in as the Observer, sync, resolve (make dev and make greenbone first)
	python3 scripts/smoke-greenbone.py

book: ## Build the project book PDF into docs/book/out/ (docs/book/README.md)
	@test -x docs/book/.venv/bin/python || python3 -m venv docs/book/.venv
	@docs/book/.venv/bin/pip install --quiet -r docs/book/requirements.txt
	docs/book/.venv/bin/python docs/book/build.py

verify-hardening: ## Check container, network and HTTP hardening of the running stack
	./scripts/verify-hardening.sh

install: ## Install backend and frontend dependencies for local tooling
	cd backend && python -m pip install --require-hashes -r requirements.txt -r requirements-dev.txt
	cd frontend && npm ci --ignore-scripts

test: test-backend test-frontend ## Run all tests

test-backend: ## Backend tests against a throwaway PostgreSQL (needs Docker), with coverage gate
	cd backend && ../scripts/with-test-db.sh sh -c 'python -m pytest && alembic upgrade head && alembic check'

test-frontend: ## Frontend unit and component tests
	cd frontend && npm test

lint: ## Lint backend and frontend
	cd backend && ruff check . && ruff format --check .
	cd frontend && npm run lint

typecheck: ## Static type checks
	cd backend && mypy app
	cd frontend && npm run typecheck

security: secrets-scan ## Local security checks (SAST + SCA + secrets)
	cd backend && bandit -q -c pyproject.toml -r app
	cd backend && pip-audit -r requirements.txt --require-hashes --disable-pip
	cd frontend && npm audit --audit-level=high

secrets-scan: ## Scan the working tree and git history for secrets
	docker run --rm -v "$$PWD:/repo:ro" $(GITLEAKS_IMAGE) git /repo --config /repo/.gitleaks.toml --redact --verbose

lock-backend: ## Re-resolve hash-pinned backend lock files
	cd backend && pip-compile -q --generate-hashes --strip-extras --allow-unsafe -o requirements.txt requirements.in
	cd backend && pip-compile -q --generate-hashes --strip-extras --allow-unsafe -o requirements-dev.txt requirements-dev.in

precommit: ## Install git pre-commit hooks
	pre-commit install

check: lint typecheck test security ## Everything CI runs
