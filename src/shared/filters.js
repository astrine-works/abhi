// School / web filter extension detection. A page can only see an extension
// through the files it lists in `web_accessible_resources`, so those are the
// probes. Checked against each extension's Chrome Web Store package:
//   resources: []      lists nothing a normal page may read, so it can't be detected
//   verified: false    package isn't publicly downloadable, probes are untested
// A miss never proves absence: treat every count as a lower bound.

const F = (slug, name, vendor, id, resources, verified = true) =>
  Object.freeze({ slug, name, vendor, id, resources: Object.freeze(resources), verified });

export const FILTER_EXTENSIONS = Object.freeze([
  F("goguardian_main", "GoGuardian", "GoGuardian", "haldlgldplgnggkjaafhelgiaglafanh", ["youtube_injection.js", "icons/static-light-16.png"], false),
  F("goguardian_license", "GoGuardian License", "GoGuardian", "lebhpmlligofigppnjkflmkagdgagcaj", ["16.png", "manifest.json"], false),
  F("securly-for-chromebooks", "Securly for Chromebooks", "Securly", "iheobagjkfklnlikgihanlhcddjoihkg", ["logo.svg", "tt-alert.svg"]),
  F("securly-for-chrome-browser", "Securly for Chrome", "Securly", "joflmkccibkooplaeoinecjbmdebglab", ["blocked.html", "icon16.png"], false),
  F("securly-for-edge-browser", "Securly for Edge", "Securly", "ckecmkbnoanpgplccmnoikfmpcdladkc", ["blocked.html", "icon16.png"], false),
  F("securly-classroom", "Securly Classroom", "Securly", "hkobaiihndnbfhbkmjjfbdimfbdcppdh", ["blocking/redirect.html", "blocking/screenlock.css"], false),
  F("lightspeed_alert_helper", "Lightspeed Alert", "Lightspeed", "jaoebcikabjppaclpgbodmmnfjihdngk", []),
  F("lightspeed_insight_agent", "Lightspeed Insight", "Lightspeed", "njdniclgegijdcdliklgieicanpmcngj", ["env/prod.json"]),
  F("lightspeed_signal_helper", "Lightspeed Signal", "Lightspeed", "hibapfglclddpijkfkglgoiegonbdnli", []),
  F("linewize_connect", "Linewize Connect", "Linewize", "ddfbkhpmcdbciejenfcolaaiebnjcbfc", ["background/assets/imgs/Close.svg", "background/assets/pages/default-blocked.html"]),
  F("blocksi_ai_web_filter", "Blocksi AI Web Filter", "Blocksi", "celjchjgliegnlalhjegfcaacphgdkij", []),
  F("lanschool_air", "LanSchool Air", "LanSchool", "baleiojnjpgeojohhhfbichcodgljmnj", []),
  F("lanschool_student", "LanSchool Student", "LanSchool", "ifeifkfohlobcbhmlfkenopaimbmnahb", []),
  F("lanschool_web_helper", "LanSchool Web Helper", "LanSchool", "honjcnefekfnompampcpmcdadibmjhlk", ["style.css", "blocked.html"]),
  F("gaggle", "Gaggle", "Gaggle", "bhahdfjamnjafbgghnaomlafjnmbimfj", ["ext/pages/blocked/index.html"]),
  F("iboss_cloud_connector", "iboss Cloud Connector", "iboss", "mkhjobnjhllkhekbbedlkmgcglgaeidc", ["index.html", "dnrPage.html"]),
  F("contentkeeper_ck_express_tp", "ContentKeeper CK Express", "ContentKeeper", "allahmdcdojnlikmpkdpcopgmjfdafch", ["loading.html", "ckSettings.html"]),
  F("cisco_security_for_chromebook", "Cisco Umbrella", "Cisco", "jgnjaoilojahgagddnkeankieagghabk", []),
  F("dnsfilter", "DNSFilter", "DNSFilter", "ahailcbfmbjeilfjapehbjlclkeffojh", ["img/icon-16.png", "manifest.json"], false),
  F("dyknow-cloud", "DyKnow Cloud", "DyKnow", "kmpjlilnemjciohjckjadmgmicoldglf", []),
  F("forcepoint_dlp_extension", "Forcepoint DLP", "Forcepoint", "emjfifdkpmbpjjpknhalbjhfbnfgljci", []),
  F("fortinet_forticlient_chrome_webfilter", "FortiClient Chrome", "Fortinet", "mbdegapampkgaclohepfibppdhongjgh", []),
  F("fortinet_forticlient_chromebook_webfilter", "FortiClient Chromebook", "Fortinet", "igbgpehnbmhgdgjbhkkpedommgmfbeao", ["block_iframe.html"]),
  F("senso_extension", "Senso.cloud", "Senso", "gkncegdiihdghhkfpnnodppcbjeeimkc", []),
  F("smoothwall_cloud_filter", "Smoothwall Cloud Filter", "Smoothwall", "jbldkhfglmgeihlcaeliadhipokhocnm", []),
  F("smoothwall_safeguarding_client", "Smoothwall Safeguarding", "Smoothwall", "donbapingkdboklmjcfmpagmdohkgphg", []),
  F("sophos_chrome_security", "Sophos Chrome Security", "Sophos", "lkffbjbdklhachngaoeelmcgijmlicph", ["res/icon-128x128.png"]),
]);

/**
 * Browser-side probe for installed filter extensions.
 * Returns an array of detected filter slugs.
 */
export async function detectFilterExtensions({ timeoutMs = 1200, fetchImpl = globalThis.fetch } = {}) {
  if (typeof fetchImpl !== "function") return [];

  const probe = async (extId, resource) => {
    const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timer = ctrl ? setTimeout(() => ctrl.abort(), timeoutMs) : null;
    try {
      const res = await fetchImpl(`chrome-extension://${extId}/${resource}`, {
        method: "GET",
        cache: "no-store",
        ...(ctrl ? { signal: ctrl.signal } : {}),
      });
      return !!res && res.ok;
    } catch {
      return false;
    } finally {
      if (timer) clearTimeout(timer);
    }
  };

  const found = await Promise.all(
    FILTER_EXTENSIONS.map(async (sig) => {
      for (const resource of sig.resources) {
        if (await probe(sig.id, resource)) return sig.slug;
      }
      return null;
    }),
  );
  return found.filter(Boolean);
}

/**
 * Aggregate, in-memory counts of detected filters. Keeps no visitor data
 * beyond the opaque keys used to deduplicate.
 */
export function createFilterTracker({ maxVisitors = 100_000 } = {}) {
  const slugs = new Set(FILTER_EXTENSIONS.map((f) => f.slug));
  const counts = new Map();
  const seen = new Set();
  let totalScans = 0;
  let filteredUsers = 0;
  let chromeOsUsers = 0;

  return {
    /** `visitorKey: null` means the caller already deduplicated. */
    record(visitorKey, detected = [], { chromeOs = false } = {}) {
      if (visitorKey !== null) {
        if (!visitorKey || typeof visitorKey !== "string" || seen.has(visitorKey)) return false;
        // Full: forget the oldest one, not everybody.
        if (seen.size >= maxVisitors) seen.delete(seen.values().next().value);
        seen.add(visitorKey);
      }

      totalScans += 1;
      if (chromeOs) chromeOsUsers += 1;
      const valid = new Set(Array.isArray(detected) ? detected.filter((s) => slugs.has(s)) : []);
      if (valid.size) filteredUsers += 1;
      for (const slug of valid) counts.set(slug, (counts.get(slug) || 0) + 1);
      return true;
    },

    summary() {
      const items = FILTER_EXTENSIONS.map((entry) => {
        const users = counts.get(entry.slug) || 0;
        const percent = totalScans > 0 ? Math.round((users / totalScans) * 1000) / 10 : 0;
        return { ...entry, detectable: entry.resources.length > 0, users, percent };
      }).sort((a, b) => b.users - a.users || a.name.localeCompare(b.name));

      return {
        totalScans,
        filteredUsers,
        unfilteredUsers: totalScans - filteredUsers,
        chromeOsUsers,
        catalogSize: FILTER_EXTENSIONS.length,
        items,
      };
    },

    reset() {
      counts.clear();
      seen.clear();
      totalScans = 0;
      filteredUsers = 0;
      chromeOsUsers = 0;
    },
  };
}
