IMAGE ?= yubi-voice-audit:1.0.0
PYTHON ?= python
PYTHONPATH_ENV = PYTHONPATH=src
SAMPLE_SIZE ?= 10000
BENCH_CALLS ?= 100000
ARTIFACTS_DIR ?= $(CURDIR)/artifacts

.PHONY: run local-run test docker-test benchmark local-benchmark verify clean

run:
	docker build -t $(IMAGE) .
	mkdir -p "$(ARTIFACTS_DIR)" && chmod a+rwx "$(ARTIFACTS_DIR)"
	docker run --rm --network=none -v "$(ARTIFACTS_DIR):/app/artifacts" $(IMAGE) \
		python -m yubi_voice_audit run --sample-size $(SAMPLE_SIZE) --out /app/artifacts

local-run:
	$(PYTHONPATH_ENV) $(PYTHON) -m yubi_voice_audit run --sample-size $(SAMPLE_SIZE) --out "$(ARTIFACTS_DIR)"

test:
	$(PYTHON) -m pytest

docker-test:
	docker build -t $(IMAGE) .
	docker run --rm --network=none $(IMAGE) python -m pytest

benchmark:
	docker build -t $(IMAGE) .
	mkdir -p "$(ARTIFACTS_DIR)/benchmark" && chmod a+rwx "$(ARTIFACTS_DIR)/benchmark"
	docker run --rm --network=none -v "$(ARTIFACTS_DIR)/benchmark:/app/artifacts" $(IMAGE) \
		python -m yubi_voice_audit benchmark --calls $(BENCH_CALLS) --out /app/artifacts

local-benchmark:
	$(PYTHONPATH_ENV) $(PYTHON) -m yubi_voice_audit benchmark --calls $(BENCH_CALLS) --out "$(ARTIFACTS_DIR)/benchmark"

verify:
	docker run --rm --network=none -v "$(ARTIFACTS_DIR):/app/artifacts" $(IMAGE) \
		python -m yubi_voice_audit verify-audit --audit-dir /app/artifacts/audit

clean:
	rm -rf "$(ARTIFACTS_DIR)" .pytest_cache .hypothesis build dist src/*.egg-info
	find . -type d -name "__pycache__" -exec rm -rf {} +
