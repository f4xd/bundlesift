import type { HostGroup, InternalReason } from "../types.ts";

/** Country-code suffixes. */
const COUNTRY_TLDS =
  "ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm bn bo br bs bt bw by bz " +
  "ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg er es et eu fi fj fk " +
  "fm fo fr ga gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir " +
  "is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mg mh mk " +
  "ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl " +
  "pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sk sl sm sn so sr ss st su sv sx sy sz tc " +
  "td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug uk us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw";

/** A working subset of the generic suffixes. The full public suffix list is too large for the browser build. */
const GENERIC_TLDS =
  "com net org edu gov mil int info biz pro mobi asia tel jobs cat coop aero museum arpa app dev cloud tech xyz " +
  "online site store shop blog club vip live news media world today life link click space website agency digital " +
  "studio design global group network systems solutions services software company team work tools zone one page " +
  "wiki run fun games health finance bank money pay academy education school university law legal consulting " +
  "engineering energy international partners capital ventures exchange market trade social community support " +
  "help center care plus expert host hosting domains codes build security art eco bio earth green film music " +
  "audio photo photos gallery chat cafe travel tours city land house homes estate rent sale deals gift toys kids " +
  "family love fit style fashion beauty auto car cars bike taxi hotel holiday events email top science institute " +
  "foundation church charity gives training careers recruit insure insurance credit loans fund invest tax data " +
  "computer technology express delivery supply parts repair farm garden golf football soccer tennis yoga show " +
  "theater tickets radio fm tv press report review reviews guide tips directory management marketing";

/** Reserved names used in documentation, tests and private networks. */
const RESERVED_TLDS = "test example invalid localhost local internal corp lan intranet home localdomain private";

const KNOWN_TLDS = new Set(`${COUNTRY_TLDS} ${GENERIC_TLDS} ${RESERVED_TLDS}`.split(" "));

/**
 * Suffixes that are also common property names or file extensions. A bare
 * name ending in one of these (user.id, readme.md) is far more often code than
 * a host, so such names only count as hosts inside a full address.
 */
const AMBIGUOUS_TLDS = new Set(
  (
    "md sh pl rs so py is to in id at by do as it me my no am be cc ms gs st tk name link email top page one run " +
    "new data show review fit style zone tips guide report press tv fm pro info app art car fun live love media " +
    "news plus site work team tools host land sale gift kids city tax fund help care cat tel int biz mobi"
  ).split(" "),
);

/** Second-level public suffixes, so that example.co.uk is one site and not a child of co.uk. */
const MULTI_PART_SUFFIXES = new Set(
  (
    "co.uk org.uk ac.uk gov.uk me.uk ltd.uk plc.uk net.uk sch.uk nhs.uk com.au net.au org.au edu.au gov.au id.au " +
    "co.nz net.nz org.nz govt.nz ac.nz co.jp ne.jp or.jp ac.jp go.jp com.br net.br org.br gov.br com.cn net.cn " +
    "org.cn gov.cn com.mx org.mx gob.mx co.in net.in org.in gov.in ac.in co.za org.za gov.za ac.za com.tr org.tr " +
    "gov.tr com.sg edu.sg gov.sg com.hk org.hk gov.hk co.kr or.kr go.kr com.tw org.tw gov.tw com.ar gob.ar co.il " +
    "org.il gov.il ac.il com.ua co.ua gov.ua com.pl net.pl org.pl com.ru com.es com.pt com.co com.pe com.ve " +
    "com.ec com.uy com.py com.bo com.do com.gt com.pa com.ph com.my com.vn com.pk com.bd com.np com.lk co.id " +
    "or.id go.id ac.id co.th or.th go.th ac.th com.sa com.eg com.ng com.gh co.ke co.tz co.ug com.dz com.ma " +
    "com.tn com.qa com.kw com.bh com.om com.jo com.lb co.at or.at gv.at ac.at co.hu com.gr com.cy com.mt com.ro " +
    "co.rs com.hr home.arpa"
  ).split(" "),
);

const INTERNAL_SUFFIXES = [
  "internal",
  "local",
  "corp",
  "lan",
  "intranet",
  "home",
  "localdomain",
  "private",
  "home.arpa",
];

const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export function parseIPv4(host: string): [number, number, number, number] | null {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (match === null) return null;
  const octets = [Number(match[1]), Number(match[2]), Number(match[3]), Number(match[4])];
  if (octets.some((octet) => octet > 255)) return null;
  return octets as [number, number, number, number];
}

function isIPv6(host: string): boolean {
  return host.includes(":") && /^[0-9a-f:.]+$/i.test(host);
}

function internalIPv4(octets: readonly number[]): InternalReason | null {
  const [a = 0, b = 0] = octets;
  if (a === 127) return "loopback-address";
  if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return "private-address";
  if (a === 169 && b === 254) return "link-local-address";
  if (a === 100 && b >= 64 && b <= 127) return "shared-address";
  if (a === 0) return "private-address";
  return null;
}

function internalIPv6(host: string): InternalReason | null {
  const lower = host.toLowerCase();
  if (lower === "::1") return "loopback-address";
  if (/^f[cd][0-9a-f]{0,2}:/.test(lower)) return "private-address";
  if (/^fe[89ab][0-9a-f]?:/.test(lower)) return "link-local-address";
  const mapped = /^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(lower);
  if (mapped !== null) {
    const octets = parseIPv4(mapped[1] ?? "");
    return octets === null ? null : internalIPv4(octets);
  }
  return null;
}

/** Lower case, no brackets, no trailing dot. */
export function cleanHost(host: string): string {
  let out = host.trim().toLowerCase();
  if (out.startsWith("[") && out.endsWith("]")) out = out.slice(1, -1);
  if (out.endsWith(".")) out = out.slice(0, -1);
  return out;
}

/** Why a host looks internal, or null when it looks public. */
export function internalReason(rawHost: string): InternalReason | null {
  const host = cleanHost(rawHost);
  if (host.length === 0 || host.includes("{")) return null;
  const v4 = parseIPv4(host);
  if (v4 !== null) return internalIPv4(v4);
  if (isIPv6(host)) return internalIPv6(host);
  if (host === "localhost" || host.endsWith(".localhost")) return "localhost";
  for (const suffix of INTERNAL_SUFFIXES) {
    if (host === suffix || host.endsWith(`.${suffix}`)) return "internal-suffix";
  }
  if (!host.includes(".")) return "single-label";
  return null;
}

/**
 * The part of a host that names the site: the last two labels, or three under
 * a known second-level suffix. Addresses and single labels are returned whole.
 */
export function registrableDomain(rawHost: string): string {
  const host = cleanHost(rawHost);
  if (parseIPv4(host) !== null || isIPv6(host)) return host;
  const labels = host.split(".");
  if (labels.length <= 2) return host;
  const lastTwo = labels.slice(-2).join(".");
  const take = MULTI_PART_SUFFIXES.has(lastTwo) ? 3 : 2;
  return labels.slice(-take).join(".");
}

/** Turns what a user typed for a site (a domain, a host or an address) into its registrable domain. */
export function normaliseSite(input: string): string | null {
  let text = input.trim().toLowerCase();
  if (text.length === 0) return null;
  text = text.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  text = text.replace(/[/?#].*$/, "");
  text = text.replace(/^[^@]*@/, "");
  if (text.startsWith("[")) {
    const close = text.indexOf("]");
    if (close < 0) return null;
    return text.slice(1, close);
  }
  text = text.replace(/:\d+$/, "");
  if (text.startsWith("*.")) text = text.slice(2);
  const host = cleanHost(text);
  if (host.length === 0 || /[^a-z0-9.:_-]/.test(host)) return null;
  return registrableDomain(host);
}

export function classifyHost(
  rawHost: string,
  sites: ReadonlySet<string>,
): { group: HostGroup; internalReason: InternalReason | null } {
  const reason = internalReason(rawHost);
  if (reason !== null) return { group: "internal", internalReason: reason };
  const host = cleanHost(rawHost);
  if (host.includes("{")) {
    // A host with a run-time part: compare the static tail when there is one.
    const tail = host.slice(host.lastIndexOf("}") + 1).replace(/^\./, "");
    if (tail.includes(".") && sites.size > 0) {
      return { group: sites.has(registrableDomain(tail)) ? "same-site" : "third-party", internalReason: null };
    }
    return { group: "unclassified", internalReason: null };
  }
  if (sites.size === 0) return { group: "unclassified", internalReason: null };
  return { group: sites.has(registrableDomain(host)) ? "same-site" : "third-party", internalReason: null };
}

export function isValidHostname(host: string): boolean {
  if (host.length === 0 || host.length > 253) return false;
  return host.split(".").every((label) => LABEL.test(label));
}

export interface BareHost {
  host: string;
  port: string | null;
  rest: string;
}

/** Suffixes that are hardly ever the last word of a dotted key such as "errors.network". */
const UNMISTAKABLE_TLDS = new Set("com net org edu gov io co ai".split(" "));

/** Generic suffixes that are not everyday words either. */
const TECHNICAL_TLDS = new Set("dev cloud tech xyz".split(" "));

/** Suffixes of private networks that are accepted on a bare name. */
const PRIVATE_SUFFIXES = new Set("internal local corp lan intranet localdomain".split(" "));

const COUNTRY_CODES = new Set(COUNTRY_TLDS.split(" "));

/** First labels that say "this is a host". */
const HOST_LABELS = new Set(
  (
    "www api apis cdn static assets img images media mail smtp auth login sso id accounts app apps admin portal " +
    "gateway gw dev staging stage test qa uat prod beta internal intranet vpn db cache git ci docs status support " +
    "shop store pay payments billing m mobile ws socket graphql backend service services svc proxy edge origin " +
    "files upload uploads download downloads storage analytics metrics logs monitor wiki"
  ).split(" "),
);

const HOST_KEY = /host|domain|origin|server/i;

/**
 * Whether a dotted name with no scheme, port or path is a host. Bundles are
 * full of dotted strings that are not: translation keys ("errors.network",
 * "nav.home", "status.online"), property paths and file names. So the name has
 * to give a reason: a top-level domain that is hardly ever a word, a country
 * code or private suffix behind a host-like first label, or a leading "www".
 */
function isTellingName(labels: readonly string[], tld: string): boolean {
  if (UNMISTAKABLE_TLDS.has(tld)) return true;
  const first = labels[0] ?? "";
  if (labels.length >= 3) {
    if (first === "www") return true;
    if (MULTI_PART_SUFFIXES.has(labels.slice(-2).join("."))) return true;
    if (HOST_LABELS.has(first) && (COUNTRY_CODES.has(tld) || TECHNICAL_TLDS.has(tld))) return true;
  }
  return HOST_LABELS.has(first) && PRIVATE_SUFFIXES.has(tld);
}

export interface BareHost {
  host: string;
  port: string | null;
  rest: string;
}

/**
 * Reads a string that is nothing but a host, with an optional port and path,
 * for example "api.example.com:8443/v1". Deliberately strict: a bare name is
 * taken only when it has a port or a path, when the property it is assigned to
 * says it is a host, or when the name itself is telling (see isTellingName).
 */
export function parseBareHost(text: string, key: string | null = null): BareHost | null {
  if (text.length < 4 || text.length > 300) return null;
  const match = /^([A-Za-z0-9.-]+)(?::(\d{1,5}))?(\/[^\s]*)?$/.exec(text);
  if (match === null) return null;
  const host = (match[1] ?? "").toLowerCase();
  const port = match[2] ?? null;
  const rest = match[3] ?? "";
  const v4 = parseIPv4(host);
  if (v4 !== null) {
    // A dotted quad on its own is usually a version number. Keep the ones in private ranges, or with a port.
    return internalIPv4(v4) !== null || port !== null ? { host, port, rest } : null;
  }
  if (!isValidHostname(host)) return null;
  const labels = host.split(".");
  if (labels.length < 2) return null;
  const tld = labels[labels.length - 1] ?? "";
  if (!KNOWN_TLDS.has(tld) || AMBIGUOUS_TLDS.has(tld)) return null;
  // Names such as "socket.io" are libraries first.
  if (host === "socket.io" || host === "engine.io") return null;
  const telling =
    port !== null || rest.length > 0 || (key !== null && HOST_KEY.test(key)) || isTellingName(labels, tld);
  return telling ? { host, port, rest } : null;
}

export function isKnownTld(tld: string): boolean {
  return KNOWN_TLDS.has(tld.toLowerCase());
}
