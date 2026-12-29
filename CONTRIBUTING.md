# Contributing

Thanks for your interest!

## Development

```
pip install -e ".[dev]"
ruff check .
ruff format --check .
mypy
pytest --cov
```

All of the above run in CI across Python 3.11-3.14 (Linux) and on Windows. The `measure` extra adds
matplotlib for the figure; the Docker and lab jobs build the images and run the end-to-end flows.

## Guidelines

- Keep the core a pure function of the log: no network, no live server. The real traffic path is
  exercised by the lab, not the unit tests.
- New signatures go in `signatures.py` (or a YAML file); add a labelled example to the measurement so
  precision/recall stay honest, and a benign look-alike so false positives stay at zero.
- Add or update a test for every behavioural change; coverage must stay at or above 90%.
- If you change what `measure` reports, regenerate `docs/results` (`webids measure`) so the docs tests
  pass.
- Conventional, present-tense commit messages.
