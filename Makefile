.PHONY: install dev run watch clean

install:
	pip install -e .

dev:
	pip install -e ".[dev]"

run:
	fast-recon scan

watch:
	fast-recon watch --interval 300

clean:
	rm -rf build/ dist/ *.egg-info __pycache__
	find . -type d -name __pycache__ -exec rm -rf {} +
