# `LabelSet.matches_any` micro-benchmark

Step 25 of `docs/100_STEPS.md`: prove that
`LabelSet.matches_any(pattern)` scales linearly in the size of the
set, *not* quadratically in (set size × pattern complexity) and not
super-linearly because the pattern is being re-parsed once per label.

The benchmark sweeps the set size `n ∈ {N, 2N, 4N, 8N, 16N}` (default
`N=1024`), times `matches_any` on each set with both the matching and
non-matching pattern variants, and fits a least-squares slope in
log-log space. Linear scaling means the slope is `≈ 1.0`; the script
fails (`exit 1`) if the empirical slope exceeds `1.4` (a 40% margin
that absorbs CPU jitter on a busy laptop / CI runner).

## Usage

```
python -m benchmarks.labelset_matches_any.bench
```

or, with a custom budget,

```
python benchmarks/labelset-matches-any/bench.py --base 2048 --steps 5 --reps 5
```

A CSV summary is written to `benchmarks/labelset-matches-any/last.csv`
so the dashboard (Phase 11, Step 98) can track regressions over time.

## Why O(n), not O(n·m)?

The previous implementation called `Label.matches(pattern)` inside a
generator expression; `matches` itself called `Label.from_str` when
the pattern was a string. With a string pattern, that meant **n**
parses per `matches_any` invocation — clearly not O(n) in any useful
sense. The new implementation parses the pattern exactly once at the
top of the call and then does a constant-time check per label
(`name` equality plus a tiny `len(pattern.attrs)`-bounded attr loop),
so the total cost is `O(n) + O(|pattern.attrs|)` and the
`pattern.attrs` term is independent of the set size.
