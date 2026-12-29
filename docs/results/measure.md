# Measurement

webids 1.0.0.

## Detection accuracy

Over 10 labelled requests (6 attacks, 4 benign) the detector has precision **100%** and recall **100%** with **0** false positives.

## Regression trap

**5/5** edge cases pass: percent-encoded traversal decoded and caught, double-encoded traversal caught, matching is case-insensitive, a benign path containing "union" is not flagged, scanner detected from the User-Agent.
