# bundlesift

> **Authorised use only.** Use this tool on systems you are authorised to test, and within the rules of the programme you are testing under. It reads JavaScript. It does not exploit anything, guess credentials, scan for vulnerabilities or try to get around rate limits, blocks or challenges. A secret candidate it finds is never tried against any service.

bundlesift is a static analyser for front-end JavaScript bundles. It does in one pass what a bug bounty hunter otherwise reads a bundle for by hand: endpoints and their methods, GraphQL operations, hosts, socket addresses, parameter names, cloud resource identifiers, feature flags and configuration, source maps, secret candidates and a list of places in the code worth a manual look. It reads code and never runs it. The same engine runs on the command line and, as a Web Worker, in a browser.

## Quick start

It needs Node.js 22.12 or later. It is not published to a package registry; run it straight from the repository.

```sh
# from GitHub, without cloning
npx --allow-git=all github:f4xd/bundlesift dist/app.js

# from a clone
git clone https://github.com/f4xd/bundlesift.git
cd bundlesift
npm install          # also builds the command line tool
npx . dist/app.js
```

npm 12 and later install from a git repository only when told to, hence `--allow-git=all`; older versions do not need it. Installing this way builds the tool on your machine first, which takes a moment.

Some things to try. The examples call the tool `bundlesift`; in a clone that is `npx .`, or run `npm link` once to put the command on your path.

```sh
# one file, JSON report on standard output
bundlesift dist/app.js

# a whole build directory, with the site named so that hosts can be grouped
bundlesift build/ --site example.com -o report.json --markdown report.md

# from a pipe, as a Markdown summary
cat bundle.js | bundlesift - --format markdown

# download a list of script addresses, only where the scope file allows it
bundlesift --scope scope.yaml --urls js-urls.txt -o report.json

# what changed between two builds
bundlesift diff old/app.js new/app.js --format markdown
```

Local files, directories and standard input need no scope file. Anything that uses the network does: without `--scope` the tool refuses to start and says why.

## What it finds

Every finding carries its location (file, line, column), a short excerpt of the code around it, and how often it was seen. Lines and columns are 1-based and refer to the input as given, so they also hold for a minified one-line file. For minified files the report adds the line in the beautified copy (see `--beautify-dir`).

The pipeline is: download (command line only), hash and deduplicate, parse, beautify, extract, report. Beautifying comes after parsing because it uses the parser's token stream; that way it never has to guess where a string, a regular expression or a template ends.

| Category            | What is found                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | Limits                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Endpoints           | Request call sites with method and path: `fetch`, `new Request`, `XMLHttpRequest.open`, axios-style calls (`client.get(url)`, `client.post(url, data)`), ky-style options (`json`, `searchParams`), the `request({ method, url })` object shape, beacons and event streams. Also client base addresses (`baseURL` and similar), router-style patterns (`/users/:id`, `/posts/[slug]`) and other path-like strings. Paths are read from string literals, template literals, `+` concatenations, `.concat()` and constants that are assigned once; the parts that are only known at run time become `{placeholders}`. | A verb call on an object the tool cannot name (`t.get(...)` in minified code) is only taken when its argument starts like an address. Values are followed through constants and object members, not through function calls or reassigned variables. An address with nothing static in it is not reported.                                                                                                                                                                                                                                                                                                                                                                                                                |
| GraphQL             | Operations and fragments in strings and tagged templates, with name, variables, top-level fields and the document; compiled document objects; `operationName` in request bodies, with a persisted query hash when there is one.                                                                                                                                                                                                                                                                                                                                                                                     | Free text is only read as GraphQL when the whole string is a document. An anonymous `{ ... }` selection is only accepted inside a `gql` or `graphql` tag.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| Hosts and addresses | Absolute addresses anywhere in strings, protocol-relative addresses and bare host names, grouped as same-site, third-party or internal-looking. Internal-looking means: private, loopback, link-local or shared address ranges, `localhost`, the suffixes `.internal`, `.local`, `.corp`, `.lan`, `.intranet`, `.home`, `.localdomain`, `.private`, and single-label hosts.                                                                                                                                                                                                                                         | Same-site needs a site: give `--site`, or let the tool take it from the address a script was downloaded from. Without one, public hosts are listed as unclassified instead of guessed. The site of a host is found with a short built-in list of suffixes, not the full public suffix list. A bare name (no scheme) is only taken when the whole string is a host and something says so: a port or a path, a top-level domain that is hardly ever a word (`.com`, `.net`, `.org`, `.io` and a few more), a host-like first label, or a property name such as `host` or `domain`. Dotted strings such as `errors.network` or `user.id` are otherwise left alone, so some bare hosts are missed. Names are never resolved. |
| Sockets             | `ws://` and `wss://` addresses, and the argument of socket constructors.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| Parameter names     | Names in query strings, in `URLSearchParams` (constructor and `append`, `set`, `get`, `has`), in `FormData.append`, in JSON bodies at call sites (`JSON.stringify({ ... })`) and in `params`, `searchParams`, `data`, `json` request options.                                                                                                                                                                                                                                                                                                                                                                       | `append`, `get` and `set` only count on objects the code visibly creates as `URLSearchParams` or `FormData`, or on `.searchParams`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| Cloud resources     | Object storage buckets, backend-as-a-service project addresses and public keys, identity pool, user pool and tenant identifiers, API gateway and function addresses, and client configuration objects. Keys that are public by design are listed here, with a note, and not as secret candidates.                                                                                                                                                                                                                                                                                                                   | The rules know a fixed set of providers and address shapes. Whether a public key is restricted cannot be seen from a bundle.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| Feature flags       | Flag lookups (`isFeatureEnabled("x")`, `variation("x", false)` and similar) with the default value when the code shows one, flag objects (`featureFlags: { newCheckout: !0 }`) and environment-style keys that switch features.                                                                                                                                                                                                                                                                                                                                                                                     | Lookup functions are recognised by name. Everyday names such as `isEnabled` only count on a receiver that is about flags.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| Configuration       | Inlined environment objects (`NODE_ENV`, `REACT_APP_*`, `VITE_*` and so on), configuration assigned to a global (`window.__APP_CONFIG__ = { ... }`), objects with several configuration-like keys, and references to environment variables that a build left in place.                                                                                                                                                                                                                                                                                                                                              | Objects are recognised by their keys. At most 40 entries per object are listed.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| Source maps         | `sourceMappingURL` comments and maps announced by a response header. Inline maps and maps that are available are summarised. With `--sources-dir`, the original source tree is rebuilt from maps that embed their sources.                                                                                                                                                                                                                                                                                                                                                                                          | The command line tool loads a referenced map only when it sits next to a local script, or when its address is in scope. It never guesses map addresses. Embedded sources are written out, not analysed.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| Secret candidates   | A small set of rules for formats that are specific enough to trust (cloud access key IDs, provider tokens, webhooks, private key blocks, JSON Web Tokens, credentials in an address, literal `Authorization` values), values assigned to secret-looking names, and, at low confidence, long high-entropy strings. Each candidate has its rule, an excerpt, a confidence level and a fingerprint.                                                                                                                                                                                                                    | Candidates, not confirmed secrets. Values are shown redacted unless `--reveal-secrets` is given. The tool never contacts a service to see whether a candidate works. Placeholders, hashes, identifiers and long embedded data are filtered out, so a secret that looks like one of those is missed.                                                                                                                                                                                                                                                                                                                                                                                                                      |
| Review hints        | HTML injection sinks (`innerHTML`, `document.write`, `insertAdjacentHTML`, `dangerouslySetInnerHTML` and others) fed with a value that is not a fixed string; dynamic code execution (`eval`, `Function`, string timers); `message` listeners whose handler never reads the origin, or checks it with a substring or pattern match; navigation whose target comes from the page address.                                                                                                                                                                                                                            | Pointers for a manual look, never vulnerability reports. There is no data-flow analysis: a handler that passes the event on to another function is reported as not checking the origin, and a navigation is only flagged when the link to the page address is visible within one step.                                                                                                                                                                                                                                                                                                                                                                                                                                   |

### When a file does not parse

A file is parsed as a module, then as a script. If both fail, an error-tolerant parser takes over and text patterns cover what its tree may have dropped. If that fails too, or the file is larger than the limit for syntax analysis (24 MB), only text patterns are used. The report says which mode each file got and why (`files[].parse`), and each finding says whether it came from the syntax tree or from a pattern (`detectedBy`).

## Output

The JSON report is the complete record. Its format has a version (`schemaVersion`, now `1.0`) and is published as JSON Schema in [`schema/report.schema.json`](schema/report.schema.json) and [`schema/diff.schema.json`](schema/diff.schema.json). A test validates the reports of the test fixtures against it, and the schema allows no fields it does not list, so the two cannot drift apart unnoticed.

| Field                           | Content                                                                                                                                              |
| ------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `schemaVersion`, `kind`, `tool` | Format version, `"analysis"`, tool name and version.                                                                                                 |
| `options`                       | The sites used for grouping hosts, and whether secrets are shown in full.                                                                            |
| `files`                         | Per analysed file: name, SHA-256, size, lines, whether it is minified and was beautified, other inputs with the same content, and how it was parsed. |
| `summary`                       | Counts per category, per parse mode, per host group and per secret confidence.                                                                       |
| `findings`                      | `endpoints`, `graphql`, `urls`, `hosts`, `websockets`, `parameters`, `cloud`, `flags`, `config`, `sourceMaps`, `secrets`, `sinks`.                   |
| `network`                       | Only for runs that used the network: what was downloaded, what was seen and not touched, what failed.                                                |
| `generatedAt`                   | Only with `--timestamp`.                                                                                                                             |

The same input gives byte-identical JSON. Lists are ordered by content, not by where something was found; files are ordered by name; there is no time in the report unless asked for. Files with the same content are analysed once.

The Markdown summary (`--markdown <file>` or `--format markdown`) shows up to 100 rows per section and points to the JSON for the rest.

The analysed code may hold characters that a terminal acts on, or that do not show: control characters such as the escape that starts a colour or clears the screen, characters that turn the direction of text, zero width characters. None of them leaves the command line tool as it is. In the JSON report they are JSON escapes (`\u001b`), so the data is what it was; in the Markdown summary and in messages they are written out (`\u{1b}`), so that a reader sees that they are there.

### Secret values

By default a candidate is shown as its first and last characters (`ghp_…q7R8`); values shorter than 12 characters are hidden completely. The same masking is applied to the excerpts of all findings and to any other field a candidate shows up in, such as an address with a token in its query string. `--reveal-secrets` shows values in full. The fingerprint (the start of the SHA-256 of the value) lets two reports be compared without revealing anything. Rebuilt source trees and beautified copies are your own files written as they are; nothing is masked in them.

## Command line reference

```text
bundlesift [options] <input>...
bundlesift diff [options] <old> <new>
```

Inputs: a file; a directory (every `.js`, `.mjs` and `.cjs` file below it; hidden directories, `node_modules` and symbolic links are skipped); `-` for JavaScript on standard input; an `http(s)` address; and `--urls <file>` for a list of addresses, one per line or as JSON Lines with a `url` field (`--urls -` reads the list from standard input). That is the format the recon tool exports. White space around a line is not part of it; the value of a `url` field is taken as it is written.

| Option                        | Meaning                                                           |
| ----------------------------- | ----------------------------------------------------------------- |
| `-s, --scope <file>`          | The scope file. Required for anything that uses the network.      |
| `-u, --urls <file>`           | A list of addresses to download. Repeatable.                      |
| `--no-source-maps`            | Do not load source maps that scripts refer to.                    |
| `--timeout <seconds>`         | How long to wait for an answer. Default 30.                       |
| `--retries <n>`               | Extra attempts after a failed request. Default 2.                 |
| `--max-redirects <n>`         | Redirects to follow. Default 5.                                   |
| `--site <domain>`             | The site the bundle belongs to. Repeatable.                       |
| `--reveal-secrets`            | Show secret candidates in full.                                   |
| `--max-bytes <size>`          | Refuse more input than this, for example `64m`. Default `256m`.   |
| `--timestamp`                 | Put the time of the run in the report.                            |
| `-o, --output <file>`         | Write the JSON report to a file instead of standard output.       |
| `--markdown <file>`           | Also write a Markdown summary.                                    |
| `-f, --format <kind>`         | What goes to standard output: `json` (the default) or `markdown`. |
| `--compact`                   | JSON on one line.                                                 |
| `--sources-dir <dir>`         | Rebuild original sources from source maps that embed them.        |
| `--beautify-dir <dir>`        | Write beautified copies of minified files.                        |
| `--exit-code`                 | With `diff`: exit with 5 when the two sides differ.               |
| `-q, --quiet`                 | No progress messages on standard error.                           |
| `-h, --help`, `-V, --version` | Help and version.                                                 |

Exit codes: `0` done; `1` unexpected error; `2` wrong usage, including network input without `--scope`; `3` the scope file is invalid; `4` done, but some inputs could not be read or downloaded (the report is still written); `5` `diff --exit-code` found differences.

### Rebuilt sources and beautified copies

`--sources-dir` and `--beautify-dir` take a new or empty directory and refuse anything else, so no existing file can be overwritten. File names in a source map come from whoever built the bundle and are not trusted: each name is turned into a relative path that stays inside the output directory. Schemes, drive letters, leading slashes and `..` are removed, control and other unsafe characters are replaced, hidden names get a leading underscore (so a map cannot plant `.git` or `.npmrc`), and two sources never land on the same path, also on file systems that ignore case. Files are created only where nothing exists yet.

## Network rules and the scope file

The command line tool sends a request only when a scope file allows it.

- Every address is checked against the scope file before a request is made, and so is every redirect hop before it is followed. A source map is loaded only when its own address is in scope.
- An address that is out of scope is recorded in `network.seenNotTouched` and nothing is sent to it.
- A host is checked as the address writes it. Nothing is trimmed off it and no notation is translated. An IPv4 address counts only as four decimal numbers without leading zeros, so `https://3221225985/`, `https://0xc0.0.2.1/`, `https://192.0.2.0x1/`, `https://192.0.2.01/` and `https://127.1/` are in no scope, whatever the file says about the address that a URL parser would make of them. Neither is a host that is not ASCII, or one with white space or a percent sign in it. A colon after the host is followed by a port, which is one to five digits that make a number up to 65535: with nothing after the colon, or with anything else there, the host is in no scope, so `https://example.com:/` is not requested although a URL parser reads it as `https://example.com/`. Such an address is recorded in `network.seenNotTouched` as it was written, and nothing is sent to it. The same holds for a redirect and for a source map reference that names such a host.
- Only `GET` requests are made, to `http` and `https` addresses without credentials in them. No cookies are sent.
- The user agent, headers and rate limit of the programme that owns the host apply. The default is at most two requests a second per host, with jitter, and four requests in flight per programme. A host is one host however an address spells it: `example.com.` counts with `example.com`, and an IPv4-mapped IPv6 address with the IPv4 address it stands for.
- Failed requests are retried with a growing pause. `Retry-After` is honoured.
- An answer of `429`, a block page or a challenge page means back off: the tool slows down, and when it does not help or the host asks for a long pause it stops requesting that host for the rest of the run and reports it. It does not try to get around a block.

The scope file is YAML:

```yaml
version: 1
programmes:
  - name: example-programme
    include:
      - "example.com" # an exact host
      - "*.example.com" # any depth of subdomain, not example.com itself
      - "192.0.2.0/28" # an IP range, or a single IP
    exclude: # always wins over include
      - "status.example.com"
    request: # optional
      user_agent: "name/1.0 (+contact)"
      headers:
        X-Research: "handle"
      rate_limit:
        requests_per_second: 2
        concurrency: 4
```

The full reference, shared with the recon tool, is in [`docs/scope-file.md`](docs/scope-file.md). In short: a host is matched as it is written, without regard to case, without its port and without one trailing dot, the port being taken off first; a host that could not be written as an entry is in no scope; the first programme in the file that includes a host and does not exclude it owns it; a host name never matches an IP entry, because names are not resolved to decide scope; an IPv4-mapped IPv6 address counts as the IPv4 address it stands for; a name with letters outside ASCII is written in its `xn--` form, in the file and in an address, and that form is compared as it is written.

The file is read strictly, so that it means the same to both tools and a typo cannot change what is in scope. A file with a problem is refused as a whole, the problems are listed with their place (the first hundred, when there are more), and no request is made. These are errors:

- an unknown key at any level, a key that appears twice in one mapping, and a key with nothing after it;
- a missing `version`, or one that is not the plain number `1`; no programmes; a programme without an `include` entry;
- a programme name that is not 1 to 100 printable characters long, counted as Unicode code points, once the white space around it is taken off, and two programmes whose names are then the same. White space is U+0009 to U+000D, U+0020, U+0085, U+00A0, U+1680, U+2000 to U+200A, U+2028, U+2029, U+202F, U+205F and U+3000, and nothing else: U+001C to U+001F and the byte order mark U+FEFF stay in the name, also at its edge, and the name is then refused because they do not print;
- an `include` or `exclude` that is not a list of strings;
- an entry that is not a bare host, a wildcard, an IP address or a range in its plain form: one with a scheme, a port, a path, credentials or white space; a `*` anywhere but as the whole leftmost label; a range with bits set beyond its prefix length (`192.0.2.1/28`) or with a netmask after the slash; an address in square brackets; an IPv4-mapped IPv6 address or range; `*.` in front of an IP address; an address or a range followed by a dot (`192.0.2.1.`);
- an entry that is not ASCII. A name with other letters is written in its `xn--` form; a label that starts with `xn--` is compared as it is written, and is not decoded or checked;
- a host name that is longer than 253 characters, counted without `*.` and without its trailing dot, or that is not made of labels of 1 to 63 letters, digits, hyphens and underscores with no hyphen at either end, or whose last label is a number: all digits, or `0x` with hexadecimal digits or with nothing after it. The last part refuses what is nearly an IPv4 address, or is one to a URL parser or a resolver: `127.1`, `010.0.0.1`, `0x7f.1`, `3221225985`, `0x7f`, `a.0x1f`. A name such as `a.0xg` or `0x1f.example.com` is fine;
- a header by whose name proxies say where a request came from or where it should go, since sending it would spoof origin or identity: `Via` and `Forwarded`; every name with `forwarded` in it (`X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`); every name that ends in `-ip`, `-addr` or `clientip` (`X-Real-IP`, `X-Client-IP`, `True-Client-IP`, `X-Remote-Addr`, `X-ClientIP`); and `X-Host`, `X-Original-Host`, `X-HTTP-Host-Override`, `X-Original-URL`, `X-Rewrite-URL`, `X-HTTP-Method-Override`, `X-HTTP-Method` and `X-Method-Override`. Names are compared without regard to case;
- a header that the HTTP client owns or that changes how the connection behaves (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`, `Upgrade`, `TE`, `Trailer`, `Expect`, `Proxy-Authorization`, `Proxy-Connection`); a header name that is not an HTTP token; two header names in one programme that differ only in case;
- a header value or a `user_agent` that is not one line of printable ASCII: an empty one, one with a space or a tab at either end, one with a line break, another control character or a non-ASCII character in it. A tab inside is fine;
- a number that is not written plainly, or that is out of bounds. `requests_per_second` is digits with an optional fraction (`2`, `0.5`): at most four digits before the point and three after it, above zero and at most 1000. `concurrency` is at most four digits, from 1 to 1000. Neither is in quotes. A sign, an exponent, a leading zero, an underscore, `0x`, `.inf` and the like are errors, and so is `3.0` for the concurrency;
- a string (a name, an entry, a header name or value, the user agent) that is not written on one line, in single or double quotes or as a plain word. A plain word starts with an ASCII letter, goes on with ASCII letters, digits, dots, hyphens and underscores, and is not `y`, `n`, `yes`, `no`, `on`, `off`, `true`, `false` or `null` in any capitalisation. So `example.com` and `example-programme` need no quotes, and `192.0.2.1`, `2001:db8::1`, `*.example.com`, `tool/1.0`, `Example programme` and `123` do. A block scalar (`|` or `>`) is an error, and so is a string in quotes that runs over more than one line. The keys of the format may stand in quotes too, so a file written as JSON loads;
- anchors, aliases, tags, merge keys and a second YAML document. An entry that starts with `*` must be in quotes, since YAML takes it for an alias otherwise;
- a control character other than a tab or a line end, or the line separator U+2028 or the paragraph separator U+2029, anywhere in the file, comments included. A line ends in a line feed, a carriage return or both, as in YAML. A byte order mark at the very start is fine, and one inside a comment is ignored;
- a tab anywhere but inside a quoted string or inside a comment: after a value, between a key and its value, in front of a comment, in a list in brackets, or on a line of its own;
- a `#` outside quotes that is not at the beginning of a line or after a space. Directly after a value in quotes, a bracket, a brace or a comma it is an error; directly after a word without quotes it is part of that word, which is then no plain word;
- a file that is not UTF-8, or that is larger than 1 MiB.

What is not valid YAML is refused as well; that includes two `%YAML` lines, a `%YAML` line for a version other than 1.x, and a file nested too deeply to read. A single `%YAML 1.1` or `%YAML 1.2` line is fine and changes nothing, because every value is read as it is written and not by the types of one version of YAML. A programme is named in reports without the white space around its name.

Two headers that the rules allow cannot be sent as written with the HTTP client of Node: `Sec-Fetch-Mode`, in which Node puts its own value, and `__proto__`, which Node drops. The tool then makes no request for that programme and says why. A header in `headers` named `User-Agent` or `Accept`, in any case, replaces the one the tool would send. The client also adds headers of its own to every request (`Connection`, `Accept-Language`, `Accept-Encoding`, `Sec-Fetch-Mode`); next to a conditional header such as `If-None-Match` it adds `Cache-Control` and `Pragma`, and next to `Range` it adds `identity` to `Accept-Encoding`.

The shared conformance cases are in [`packages/cli/test/fixtures/scope-cases.json`](packages/cli/test/fixtures/scope-cases.json) and the test suite runs every one of them: hosts in and out of scope, files that must be refused, files that must load, and redirects.

## Diff mode

`bundlesift diff <old> <new>` compares two versions of a bundle and lists what is new and what is gone: endpoints, hosts, feature flags, secret candidates, GraphQL operations, parameter names, socket addresses and cloud resources. Flags that exist on both sides with a different value are listed as changed. Each side is a file, a directory or a JSON report made earlier; the two kinds can be mixed. It never uses the network: to compare downloaded bundles, analyse each one first and compare the two reports.

Findings are matched on what they are, not where they are, so moving code around does not show up as a change. Placeholder names in paths are ignored (a minifier renames them from build to build), and secret candidates are matched on their fingerprint, so redacted reports can be compared.

## The browser build

`packages/web` builds the engine for a page that analyses a pasted or dropped file without sending anything anywhere. `npm run build` writes these files to `packages/web/dist/`:

| File                       | Content                                                                                                                             |
| -------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| `worker.js`                | The engine as one self-contained ES module for a Web Worker: no imports, no network code. About 260 kB, under 80 kB gzipped.        |
| `index.js`, `index.d.ts`   | A small promise-based client, the message types and the report types. The type file has no imports.                                 |
| `sample-bundle.js`         | A synthetic bundle that exercises every extractor. All its hosts are reserved example names and all its keys and tokens are filler. |
| `THIRD-PARTY-LICENSES.txt` | The licences of the parsers bundled into the worker.                                                                                |

The worker can be started from a blob address, so that it inherits a content security policy that forbids every network request:

```js
import { createClient, SAMPLE_OPTIONS } from "./dist/index.js";

// workerSource and sampleSource are the texts of worker.js and sample-bundle.js,
// loaded by the page in whatever way its policy allows.
const address = URL.createObjectURL(new Blob([workerSource], { type: "text/javascript" }));
const client = createClient(new Worker(address, { type: "module" }));

const { report } = await client.analyze(
  [{ name: "sample-bundle.js", source: sampleSource }],
  SAMPLE_OPTIONS,
  ({ stage, done, total }) => console.log(stage, done, total),
);
```

The messages, for a page that prefers to talk to the worker itself:

```text
to the worker    { type: "analyze", id, files: [{ name, source }], options? }
from the worker  { type: "progress", id, stage, done, total }
                 { type: "result", id, report }
                 { type: "error", id, message }
```

`stage` is `hash`, `parse`, `beautify`, `extract` or `report`; `done` and `total` count files. Options are `site`, `revealSecrets`, `maxTotalBytes`, `maxLocations`, `includeBeautified` and `generatedAt`. With `includeBeautified` the result also carries `beautified: [{ name, source }]`. A `.map` file sent next to its script is attached to it.

The worker accepts up to 20 MB of source per request by default; a request can raise that to at most 64 MB. Above the limit it answers with an error message written for the person at the page. The analysis is synchronous inside the worker, and progress is posted between stages and files. The test suite runs a generated 5 MB one-line bundle through the built worker and fails if the worker is ever silent for more than 20 seconds between two messages; on the machine this was developed on, the whole run took two to three seconds.

How "no network" is kept:

- The engine (`packages/core`) is type-checked without any browser or Node type library, so it cannot use an API that is not plain JavaScript, and a lint rule forbids the network globals by name.
- The build and a test scan the built `worker.js` and fail if it has an import, a re-export or a dynamic import, or if the names `fetch`, `XMLHttpRequest`, `WebSocket`, `EventSource`, `sendBeacon` or `importScripts` appear anywhere in its text. The engine has to recognise those names in the code it reads, so it spells them in pieces at run time; that is what lets the check be a plain text search that anyone can repeat with `grep`.
- None of this replaces the content security policy of the page. It is there so that the policy never has anything to block.

## Limits and non-goals

- It is static. It does not run the code, load pages, follow script tags, crawl or probe. It does not deobfuscate beyond joining static concatenations and following constants.
- It reports what the code says, not what the server does. An endpoint in a bundle may be dead; a host may not exist.
- It is not a vulnerability scanner. Review hints and secret candidates are starting points for reading, with no claim that anything is exploitable.
- Value tracking is local and best effort: constants assigned once, object members and `a || "fallback"`. Code that goes through `with` or `eval` is not modelled.
- Sources embedded in a source map are written out with `--sources-dir`, not analysed. TypeScript and JSX go through the tolerant parser and the pattern fallback, with lower precision. Point the tool at built JavaScript.
- Very large files (over 24 MB) are read with text patterns only.
- The command line tool downloads only the addresses it is given. It does not discover scripts on its own; that is the job of the recon tool.
- Developed and tested on Node.js 24. Node.js 22 is in the CI matrix.

## Development

```sh
npm install
npm run verify     # lint, format check, strict type check, build, tests
```

| Path                 | Content                                                                   |
| -------------------- | ------------------------------------------------------------------------- |
| `packages/core`      | The engine: source text in, report object out. No Node APIs, no network.  |
| `packages/cli`       | The command line tool: inputs, the scope file, the fetcher, output files. |
| `packages/web`       | The browser build and the sample bundle.                                  |
| `schema`             | JSON Schema of the report and of the comparison.                          |
| `docs/scope-file.md` | The scope file reference, shared with the recon tool.                     |

The tests use synthetic bundles written for this repository; none comes from a real site. The test suite never touches the network: a guard fails any test that opens a connection to anything but this machine, and the fetcher is tested against a fake network and a stub server on `127.0.0.1`. Values in the tests that have the shape of credentials are put together from pieces at run time and belong to no service.

The tool's name and version are read from the root `package.json`, and the workspace packages have neutral names (`@repo/core`, `@repo/cli`, `@repo/web`). To rename the tool, change `name`, `bin` and `homepage` in the root `package.json`, the `$id` of the two schema files, and this README, then run `npm install` to refresh the lock file.

## Licence

MIT. See [LICENSE](LICENSE).
