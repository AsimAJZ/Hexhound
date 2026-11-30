# v1 risk-rating map

ADR 0015 left finding-to-level mapping open. For this implementation slice:

- No findings → Low
- FormatSpec Indicator → Medium
- HexHoundPolicy Indicator → High, including cross-family hint-layer conflicts and resource-policy caps
- Critical is unused
- Match findings are unused

The file rating is the maximum among that file’s findings. The scan overall rating remains the maximum among scanned files. Incomplete does not change the rating. Empty findings are still not Clean, Safe, or Clear.
