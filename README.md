# dns-resolver-race

Race several DNS resolvers against each other and compare their answers.
Zero dependencies — DNS packets are built and parsed by hand over UDP,
so it runs anywhere Python 3.9+ does.

Why: a resolver that is consistently slow, or whose A records diverge
from everyone else's, is worth knowing about — it can mean a stale
cache, an unexpected split-horizon view, or DNS hijacking on the path.

## Usage

```bash
python3 dns_resolver_race.py example.com
python3 dns_resolver_race.py example.com github.com --json
python3 dns_resolver_race.py example.com -r 1.1.1.1,8.8.8.8 -t 2
```

Default resolvers: `1.1.1.1`, `8.8.8.8`, `9.9.9.9`, `223.5.5.5`, `119.29.29.29`.

Results are sorted fastest-first. Exit code is `0` when every resolver
agrees, `1` when answers diverge — handy in scripts and cron checks.

## License

MIT
