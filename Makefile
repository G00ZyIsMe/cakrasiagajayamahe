# CAKRA SIAGA — control plane
COMPOSE     ?= docker compose
PORT_DASH   ?= 18000
PORT_LAB    ?= 18001
ADMIN_PW    ?= $(shell grep -E '^GARUDA_ADMIN_PASSWORD=' .env 2>/dev/null | cut -d= -f2)
# .venv yang dibangun di OS lain bisa ada tapi tidak executable; uji dulu.
PYTHON      ?= $(shell [ -x .venv/bin/python ] && .venv/bin/python -c 'import sys' >/dev/null 2>&1 && echo ".venv/bin/python" || echo "python3")
UVICORN     ?= $(shell [ -x .venv/bin/uvicorn ] && .venv/bin/uvicorn --version >/dev/null 2>&1 && echo ".venv/bin/uvicorn" || echo "uvicorn")
DOCKER_OK   := $(shell docker info >/dev/null 2>&1 && echo 1 || echo 0)

.PHONY: help up down reset demo doctor report up-local down-local demo-local ngrok ngrok-status ngrok-down mamp e2e fp bench gate1 gate2

help:
	@echo "CAKRA SIAGA — satu command buat semua"
	@echo "  make up          : naikkan Lab Merah + orchestrator (Docker atau Local)"
	@echo "  make demo        : regenerate serangan + jalankan pipeline end-to-end"
	@echo "  make down        : matikan service"
	@echo "  make reset       : reset state demo (volume, DB, blocklist, laporan)"
	@echo "  make doctor      : cek docker/python, port, .env"
	@echo "  make e2e         : 43 cek end-to-end (agent, deteksi, response, case)"
	@echo "  make fp          : korpus false-positive (target 0 deteksi)"
	@echo "  make bench       : load test Zeek 10k event/menit"
	@echo "  make gate1       : Gate 1 DLP per tahap (wajib lulus sebelum merge)"
	@echo "  make gate2       : Gate 2 DLP end-to-end (malam hari + sebelum rilis; DATASET=dir)"
	@echo "  make up-local    : jalankan langsung di localhost (tanpa Docker)"
	@echo "  make down-local  : matikan proses localhost"
	@echo "  make mamp        : periksa & restart integrasi MAMP Apache (port 8888)"
	@echo "  make ngrok       : jalankan tunnel ngrok ke port MAMP (8888)"
	@echo "  make ngrok-status: cek status dan URL publik ngrok"
	@echo "  make ngrok-down  : matikan tunnel ngrok"

up:
ifeq ($(DOCKER_OK),1)
	$(COMPOSE) up -d
	@sleep 2
	@echo "── Dashboard  → http://localhost:$(PORT_DASH)"
	@echo "── Lab Merah  → http://localhost:$(PORT_LAB)"
else
	@echo "Docker tidak aktif / belum terpasang. Menjalankan via Localhost Python..."
	@$(MAKE) up-local
endif

down:
ifeq ($(DOCKER_OK),1)
	$(COMPOSE) down
else
	@$(MAKE) down-local
endif

up-local:
	@mkdir -p data reports
	@lsof -ti:$(PORT_LAB) >/dev/null 2>&1 || (nohup $(PYTHON) lab/app/app.py > data/lab.log 2>&1 & echo $$! > .lab.pid)
	@lsof -ti:$(PORT_DASH) >/dev/null 2>&1 || (nohup $(UVICORN) server.app:app --host 0.0.0.0 --port $(PORT_DASH) > data/orchestrator.log 2>&1 & echo $$! > .orch.pid)
	@sleep 2
	@echo "── Dashboard  → http://localhost:$(PORT_DASH)"
	@echo "── Lab Merah  → http://localhost:$(PORT_LAB)"

down-local:
	@lsof -ti:$(PORT_DASH) | xargs kill -9 2>/dev/null || true
	@lsof -ti:$(PORT_LAB) | xargs kill -9 2>/dev/null || true
	@rm -f .lab.pid .orch.pid
	@echo "Service localhost dimatikan."

demo:
ifeq ($(DOCKER_OK),1)
	$(COMPOSE) run --rm attack-stream
else
	@$(PYTHON) lab/stream/generator.py
endif
	@sleep 1
	@if [ -n "$(ADMIN_PW)" ]; then \
	  TOKEN=$$(curl -s -X POST http://localhost:$(PORT_DASH)/api/login \
	    -H 'Content-Type: application/json' -d '{"password":"$(ADMIN_PW)"}' \
	    | $(PYTHON) -c "import sys,json;print(json.load(sys.stdin).get('token',''))"); \
	  curl -s -X POST http://localhost:$(PORT_DASH)/api/run -H "Authorization: Bearer $$TOKEN"; \
	else \
	  curl -s -X POST http://localhost:$(PORT_DASH)/api/run; \
	fi
	@echo ""
	@echo "── Dashboard  → http://localhost:$(PORT_DASH)   (login, approve HITL di sana)"
	@echo "── Laporan    → http://localhost:$(PORT_DASH)/api/report"

reset:
ifeq ($(DOCKER_OK),1)
	$(COMPOSE) down -v
else
	@$(MAKE) down-local
endif
	rm -rf data
	rm -f reports/*.html
	mkdir -p data reports
	@echo "state demo direset — DB baru, log bersih, blocklist kosong"

doctor:
	@bash -c 'echo "docker daemon : $$(docker info >/dev/null 2>&1 && echo OK || echo TIDAK AKTIF - Fallback ke Local Python)"; \
	echo "compose       : $$(docker compose version --short 2>/dev/null || echo N/A)"; \
	echo "python        : $$($(PYTHON) --version 2>/dev/null || echo N/A)"; \
	for p in $(PORT_DASH) $(PORT_LAB); do \
	  lsof -ti:$$p >/dev/null 2>&1 && echo "port $$p : DIPAKAI (AKTIF)" || echo "port $$p : BEBAS"; \
	done; \
	test -f .env && echo ".env          : OK" || echo ".env          : KOPI DULU (.env.example → .env)"'

e2e:
	@$(PYTHON) tools/e2e.py

fp:
	@$(PYTHON) tools/fp_corpus.py

bench:
	@$(PYTHON) tools/load_zeek.py --minutes $${MINUTES:-10} --rate $${RATE:-10000}

# CAKRA-55: gate deteksi DLP. Artefak di reports/gates/<waktu>-gateN/ (CAKRA_GATE_OUT).
gate1:
	@$(PYTHON) tools/gates.py gate1

gate2:
	@$(PYTHON) tools/gates.py gate2 $(if $(DATASET),--dataset $(DATASET))

report:
	open reports/latest.html 2>/dev/null || xdg-open reports/latest.html 2>/dev/null || echo "belum ada laporan — jalankan make demo"

mamp:
	@/Applications/MAMP/Library/bin/apachectl configtest
	@echo "MAMP Apache port 8888 -> localhost:$(PORT_DASH)"
	@curl -s -o /dev/null -w "HTTP Status MAMP: %{http_code}\n" http://localhost:8888/

ngrok:
	@if curl -s http://127.0.0.1:4040/api/tunnels >/dev/null 2>&1; then \
	  echo "ngrok sudah berjalan:"; \
	  $(MAKE) ngrok-status; \
	else \
	  nohup /opt/homebrew/bin/ngrok http 8888 --log=stdout > data/ngrok.log 2>&1 & echo $$! > .ngrok.pid; \
	  sleep 2; \
	  $(MAKE) ngrok-status; \
	fi

ngrok-status:
	@curl -s http://127.0.0.1:4040/api/tunnels | $(PYTHON) -c 'import sys, json; data = json.load(sys.stdin); [print("── ngrok Tunnel : " + t.get("public_url","") + " -> " + str(t.get("config",{}).get("addr",""))) for t in data.get("tunnels",[])]' 2>/dev/null || echo "ngrok belum aktif."

ngrok-down:
	@pkill -f "ngrok http" 2>/dev/null || true
	@rm -f .ngrok.pid
	@echo "Tunnel ngrok dihentikan."
