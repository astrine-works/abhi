// Client-side and server-side school/web filter extension detection.
// Probes chrome-extension://<id>/<web_accessible_resource> and aggregates
// anonymous per-filter usage counts without storing raw visitor PII.

export const FILTER_EXTENSIONS = Object.freeze([
  { slug: "goguardian_main", name: "GoGuardian", vendor: "GoGuardian", id: "haldlgldplgnggkjaafhelgiaglafanh", resources: ["youtube_injection.js", "icons/static-light-16.png"] },
  { slug: "goguardian_license", name: "GoGuardian License", vendor: "GoGuardian", id: "lebhpmlligofigppnjkflmkagdgagcaj", resources: ["16.png", "manifest.json"] },
  { slug: "securly-for-chromebooks", name: "Securly for Chromebooks", vendor: "Securly", id: "iheobagjkfklnlikgihanlhcddjoihkg", resources: ["blocked.html", "icon16.png"] },
  { slug: "securly-for-chromebooks-legacy", name: "Securly Legacy", vendor: "Securly", id: "iheobagjkfklnlikgihanlhcddjoihkg", resources: ["icon16.png"] },
  { slug: "securly-for-chrome-browser", name: "Securly for Chrome", vendor: "Securly", id: "joflmkccibkooplaeoinecjbmdebglab", resources: ["blocked.html", "icon16.png"] },
  { slug: "securly-for-edge-browser", name: "Securly for Edge", vendor: "Securly", id: "ckecmkbnoanpgplccmnoikfmpcdladkc", resources: ["blocked.html", "icon16.png"] },
  { slug: "securly-classroom", name: "Securly Classroom", vendor: "Securly", id: "hkobaiihndnbfhbkmjjfbdimfbdcppdh", resources: ["blocking/redirect.html", "blocking/screenlock.css"] },
  { slug: "lightspeed_alert_helper", name: "Lightspeed Alert", vendor: "Lightspeed", id: "jaoebcikabjppaclpgbodmmnfjihdngk", resources: ["icon-16.png", "manifest.json"] },
  { slug: "lightspeed_insight_agent", name: "Lightspeed Insight", vendor: "Lightspeed", id: "njdniclgegijdcdliklgieicanpmcngj", resources: ["manifest.json"] },
  { slug: "lightspeed_signal_helper", name: "Lightspeed Signal", vendor: "Lightspeed", id: "hibapfglclddpijkfkglgoiegonbdnli", resources: ["icon-16.png", "manifest.json"] },
  { slug: "linewize_connect", name: "Linewize Connect", vendor: "Linewize", id: "ddfbkhpmcdbciejenfcolaaiebnjcbfc", resources: ["background/assets/imgs/Close.svg", "background/assets/pages/default-blocked.html"] },
  { slug: "blocksi_ai_web_filter", name: "Blocksi AI Web Filter", vendor: "Blocksi", id: "celjchjgliegnlalhjegfcaacphgdkij", resources: ["content.styles.css", "ext-ico.svg"] },
  { slug: "lanschool_air", name: "LanSchool Air", vendor: "LanSchool", id: "baleiojnjpgeojohhhfbichcodgljmnj", resources: ["icon16.png", "manifest.json"] },
  { slug: "lanschool_student", name: "LanSchool Student", vendor: "LanSchool", id: "ifeifkfohlobcbhmlfkenopaimbmnahb", resources: ["images/icon16.png", "manifest.json"] },
  { slug: "lanschool_web_helper", name: "LanSchool Web Helper", vendor: "LanSchool", id: "honjcnefekfnompampcpmcdadibmjhlk", resources: ["style.css", "blocked.html"] },
  { slug: "gaggle", name: "Gaggle", vendor: "Gaggle", id: "bhahdfjamnjafbgghnaomlafjnmbimfj", resources: ["ext/pages/chat/index.html", "ext/pages/blocked/index.html"] },
  { slug: "iboss_cloud_connector", name: "iboss Cloud Connector", vendor: "iboss", id: "mkhjobnjhllkhekbbedlkmgcglgaeidc", resources: ["index.html", "dnrPage.html"] },
  { slug: "contentkeeper_ck_express_tp", name: "ContentKeeper CK Express", vendor: "ContentKeeper", id: "allahmdcdojnlikmpkdpcopgmjfdafch", resources: ["loading.html", "ckSettings.html"] },
  { slug: "cisco_security_for_chromebook", name: "Cisco Umbrella", vendor: "Cisco", id: "jgnjaoilojahgagddnkeankieagghabk", resources: ["images/UCC-SWG-Enabled-16.png", "manifest.json"] },
  { slug: "dnsfilter", name: "DNSFilter", vendor: "DNSFilter", id: "ahailcbfmbjeilfjapehbjlclkeffojh", resources: ["img/icon-16.png", "manifest.json"] },
  { slug: "dyknow-cloud", name: "DyKnow Cloud", vendor: "DyKnow", id: "kmpjlilnemjciohjckjadmgmicoldglf", resources: ["images/icon-128.png", "manifest.json"] },
  { slug: "forcepoint_dlp_extension", name: "Forcepoint DLP", vendor: "Forcepoint", id: "emjfifdkpmbpjjpknhalbjhfbnfgljci", resources: ["icon-128.png", "manifest.json"] },
  { slug: "fortinet_forticlient_chrome_webfilter", name: "FortiClient Chrome", vendor: "Fortinet", id: "mbdegapampkgaclohepfibppdhongjgh", resources: ["logo128.png", "manifest.json"] },
  { slug: "fortinet_forticlient_chromebook_webfilter", name: "FortiClient Chromebook", vendor: "Fortinet", id: "igbgpehnbmhgdgjbhkkpedommgmfbeao", resources: ["manifest.json"] },
  { slug: "senso_extension", name: "Senso.cloud", vendor: "Senso", id: "gkncegdiihdghhkfpnnodppcbjeeimkc", resources: ["gDocSetFlags.js", "images/icon.png"] },
  { slug: "smoothwall_cloud_filter", name: "Smoothwall Cloud Filter", vendor: "Smoothwall", id: "jbldkhfglmgeihlcaeliadhipokhocnm", resources: ["images/smoothwall-icon-16x16.png", "manifest.json"] },
  { slug: "smoothwall_safeguarding_client", name: "Smoothwall Safeguarding", vendor: "Smoothwall", id: "donbapingkdboklmjcfmpagmdohkgphg", resources: ["Monitor16.png", "manifest.json"] },
  { slug: "sophos_chrome_security", name: "Sophos Chrome Security", vendor: "Sophos", id: "lkffbjbdklhachngaoeelmcgijmlicph", resources: ["res/icon-128x128.png", "manifest.json"] },
]);

const VALID_SLUGS = new Set(FILTER_EXTENSIONS.map((f) => f.slug));

/**
 * Browser-side probe for installed filter extensions.
 * Returns an array of detected filter slugs.
 */
export async function detectFilterExtensions({ timeoutMs = 1200, fetchImpl = globalThis.fetch } = {}) {
  if (typeof fetchImpl !== "function") return [];
  const seen = new Set();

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

  await Promise.allSettled(
    FILTER_EXTENSIONS.map(async (sig) => {
      for (const resource of sig.resources) {
        if (await probe(sig.id, resource)) {
          seen.add(sig.slug);
          return;
        }
      }
    }),
  );

  return [...seen];
}

/**
 * Server-side privacy-preserving filter telemetry tracker.
 * Deduplicates visitors by opaque caller-supplied key and ignores unknown slugs.
 */
export function createFilterTracker({ maxVisitors = 100_000 } = {}) {
  const counts = new Map();
  const seen = new Set();
  let totalScans = 0;
  let unfilteredUsers = 0;
  let chromeOsUsers = 0;

  return {
    record(visitorKey, detected = [], { chromeOs = false } = {}) {
      if (!visitorKey || typeof visitorKey !== "string") return false;
      if (seen.size >= maxVisitors) seen.clear();
      if (seen.has(visitorKey)) return false;
      seen.add(visitorKey);

      totalScans += 1;
      if (chromeOs) chromeOsUsers += 1;

      const valid = Array.isArray(detected)
        ? [...new Set(detected.filter((s) => typeof s === "string" && VALID_SLUGS.has(s)))]
        : [];

      if (!valid.length) {
        unfilteredUsers += 1;
        return true;
      }
      for (const slug of valid) {
        counts.set(slug, (counts.get(slug) || 0) + 1);
      }
      return true;
    },

    summary() {
      const items = FILTER_EXTENSIONS.map((entry) => {
        const users = counts.get(entry.slug) || 0;
        const percent = totalScans > 0 ? Math.round((users / totalScans) * 1000) / 10 : 0;
        return { ...entry, users, percent };
      }).sort((a, b) => b.users - a.users || a.name.localeCompare(b.name));

      return {
        totalScans,
        filteredUsers: Math.max(0, totalScans - unfilteredUsers),
        unfilteredUsers,
        chromeOsUsers,
        catalogSize: FILTER_EXTENSIONS.length,
        items,
      };
    },

    reset() {
      counts.clear();
      seen.clear();
      totalScans = 0;
      unfilteredUsers = 0;
      chromeOsUsers = 0;
    },
  };
}
