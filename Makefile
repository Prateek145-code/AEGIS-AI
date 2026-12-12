.PHONY: demo test benchmark
demo:
	AEGIS_DEMO=1 python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
test:
	python -m pytest -q tests
benchmark:
	python scripts/benchmark.py
