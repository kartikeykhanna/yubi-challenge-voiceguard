# VoiceGuard - one-command entry points. Requires only Python >= 3.10 (zero third-party deps).
PY     ?= python3
IMAGE  ?= voiceguard:1.0.0
export PYTHONPATH := src
export PYTHONHASHSEED := 0

.PHONY: run test quick demo docker docker-build docker-run clean

run:            ## End-to-end: generate 100k + 20k heldout calls, audit, evaluate, report (~30 s)
	$(PY) -m voiceguard run --out out

test:           ## Unit + edge-case + invariant suites
	$(PY) -m unittest discover -s tests -p "test_*.py" -v

quick:          ## Small smoke run (10k calls)
	$(PY) -m voiceguard run --n 10000 --n-heldout 2000 --out out-quick

demo:           ## Replay one call turn-by-turn, showing live interdiction
	$(PY) -m voiceguard live --calls data/sample/calls.jsonl --dnc data/sample/dnc.txt --call-id c-0000068

docker: docker-build docker-run   ## Build (runs test suite inside the build) and run end-to-end

docker-build:
	docker build -t $(IMAGE) .

docker-run:
	mkdir -p out && docker run --rm -v "$(CURDIR)/out:/app/out" $(IMAGE)

clean:
	rm -rf out out-quick **/__pycache__
