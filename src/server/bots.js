// Known automated clients, grouped by category.
//
// Categories:
//   filter   - school / enterprise web filters and URL classifiers
//              (Securly, Deledao, GoGuardian, Lightspeed, Cisco Umbrella/Talos, ...)
//   scanner  - security scanners, link checkers, mail link-detonators, recon
//   ai       - AI training / answer-engine crawlers
//   seo      - SEO / backlink crawlers
//   search   - search engines (can be allowed, verified by reverse DNS)
//   preview  - chat / social link-preview fetchers
//   tool     - HTTP libraries, CLI tools, scraping frameworks
//   headless - headless browsers and automation frameworks
//   generic  - anything that calls itself a bot / crawler / spider
//
// UA matching is only the first and cheapest layer: most serious crawlers
// spoof a browser UA, and those are caught by the JS challenge, the
// environment checks and the proof of work instead.

const S = (cat, name, re) => ({ cat, name, re });

export const UA_SIGNATURES = [
  // --- filters & URL classifiers ------------------------------------------
  S("filter", "securly", /securly/i),
  S("filter", "deledao", /deledao/i),
  S("filter", "goguardian", /goguardian/i),
  S("filter", "lightspeed", /lightspeed(?:systems|bot|\s?filter|crawler)?/i),
  S("filter", "iboss", /\biboss/i),
  S("filter", "contentkeeper", /contentkeeper/i),
  S("filter", "netsweeper", /netsweeper/i),
  S("filter", "smoothwall", /smoothwall/i),
  S("filter", "blocksi", /blocksi/i),
  S("filter", "linewize", /linewize|family\s?zone|qoria/i),
  S("filter", "gaggle", /\bgaggle/i),
  S("filter", "bark", /\bbark(?:bot)?\b/i),
  S("filter", "hapara", /hapara/i),
  S("filter", "cisco", /cisco|umbrella|opendns|talos|ironport|senderbase/i),
  S("filter", "zscaler", /zscaler/i),
  S("filter", "fortiguard", /forti(?:guard|net|gate)/i),
  S("filter", "paloalto", /palo\s?alto|paloaltonetworks|expanse|cortex\s?xpanse/i),
  S("filter", "forcepoint", /forcepoint|websense/i),
  S("filter", "barracuda", /barracuda/i),
  S("filter", "sophos", /sophos/i),
  S("filter", "symantec", /symantec|bluecoat|blue\s?coat|nortonsafe/i),
  S("filter", "brightcloud", /brightcloud|webroot|opentext/i),
  S("filter", "trendmicro", /trend\s?micro/i),
  S("filter", "mcafee", /mcafee|trellix|skyhigh/i),
  S("filter", "kaspersky", /kaspersky/i),
  S("filter", "checkpoint", /check\s?point/i),
  S("filter", "sonicwall", /sonicwall/i),
  S("filter", "cyren", /cyren|commtouch/i),
  S("filter", "netstar", /netstar/i),
  S("filter", "untangle", /untangle|arista\s?edge/i),
  S("filter", "safedns", /safedns|cleanbrowsing|nextdns/i),
  S("filter", "qustodio", /qustodio|net\s?nanny|covenant\s?eyes/i),
  S("filter", "classifier", /url\s?(?:classif|categor)|web\s?categor/i),

  // --- security scanners & recon ------------------------------------------
  S("scanner", "virustotal", /virustotal/i),
  S("scanner", "urlscan", /urlscan/i),
  S("scanner", "netcraft", /netcraft/i),
  S("scanner", "censys", /censys/i),
  S("scanner", "shodan", /shodan/i),
  S("scanner", "securitytrails", /securitytrails/i),
  S("scanner", "phishtank", /phish(?:tank|labs|ing)/i),
  S("scanner", "safebrowsing", /safe\s?browsing/i),
  S("scanner", "mimecast", /mimecast/i),
  S("scanner", "proofpoint", /proofpoint/i),
  S("scanner", "microsoft-defender", /defender|safelinks|bing\s?preview/i),
  S("scanner", "zgrab", /zgrab|masscan|nmap|nuclei|nikto|sqlmap|wpscan|dirbuster|gobuster|ffuf|acunetix|nessus|qualys|openvas|burp/i),
  S("scanner", "internet-measurement", /internet-?measurement|expanseinc|recyber|leakix|onyphe|binaryedge|criminalip|modat/i),

  // --- AI crawlers ---------------------------------------------------------
  S("ai", "openai", /gptbot|chatgpt-user|oai-searchbot|openai/i),
  S("ai", "anthropic", /claudebot|claude-web|claude-user|claude-searchbot|anthropic/i),
  S("ai", "commoncrawl", /ccbot/i),
  S("ai", "bytedance", /bytespider|tiktokspider/i),
  S("ai", "perplexity", /perplexity/i),
  S("ai", "amazon", /amazonbot|amzn-searchbot/i),
  S("ai", "meta", /meta-external|facebookbot|meta-webindexer/i),
  S("ai", "google-ai", /google-extended|googleother|google-cloudvertexbot/i),
  S("ai", "apple-ai", /applebot-extended/i),
  S("ai", "cohere", /cohere/i),
  S("ai", "diffbot", /diffbot/i),
  S("ai", "you", /youbot/i),
  S("ai", "misc-ai", /timpibot|omgili|imagesift|ai2bot|duckassist|mistralai|petalbot|kangaroo|novaact|firecrawl|scrapegraph|crawl4ai|jina|\bexabot/i),

  // --- SEO -----------------------------------------------------------------
  S("seo", "seo", /ahrefs|semrush|mj12bot|dotbot|rogerbot|screaming\s?frog|serpstat|blexbot|dataforseo|barkrowler|seokicks|linkdex|siteauditbot|seznam|majestic|moz\.com|sistrix|ryte|botify|oncrawl|lumar|deepcrawl/i),

  // --- search engines (allow-able with verification) -----------------------
  S("search", "googlebot", /googlebot|google-inspectiontool|storebot-google|adsbot-google|mediapartners-google/i),
  S("search", "bingbot", /bingbot|msnbot|adidxbot/i),
  S("search", "applebot", /applebot/i),
  S("search", "duckduckbot", /duckduckbot/i),
  S("search", "yandex", /yandex\w*bot|yandex(?:images|metrika|direct|video|favicons)/i),
  S("search", "baidu", /baiduspider/i),
  S("search", "yahoo", /slurp/i),
  S("search", "misc-search", /sogou|exabot|mojeek|naverbot|yeti\/|qwantify|qwantbot|coccocbot/i),

  // --- link previews -------------------------------------------------------
  S("preview", "preview", /facebookexternalhit|facebot|twitterbot|slackbot|slack-imgproxy|discordbot|telegrambot|whatsapp|linkedinbot|pinterestbot|redditbot|embedly|skypeuripreview|iframely|vkshare|mastodon|bluesky|cardyb|google-pagerenderer/i),

  // --- tools & libraries ---------------------------------------------------
  S("tool", "tool", /^(?:curl|wget|httpie|aria2|libcurl|powershell|winhttp|lwp-|libwww|perl|python|php|ruby|java\/|go-http|okhttp|apache-httpclient|axios|node-fetch|undici|got\b|ky\/|deno\/|bun\/|reqwest|hyper\/|rust|dart|faraday|mechanize|guzzle|restsharp|postman|insomnia|http_request|jakarta|httpx|aiohttp|scrapy|colly|nutch|heritrix|httrack|offline\s?explorer|teleport|webcopier|wget2)/i),
  S("tool", "lib", /python-requests|python-urllib|python-httpx|aiohttp|scrapy|go-http-client|okhttp|apache-httpclient|node-fetch|undici|axios\/|java\/\d|libwww-perl|guzzlehttp|curl\/|wget\/|httrack|colly|crawlee|got\s?\(|ruby|httpclient|feedfetcher/i),

  // --- headless & automation -----------------------------------------------
  S("headless", "headless", /headless|phantomjs|slimerjs|htmlunit|jsdom|happy-?dom|puppeteer|playwright|selenium|webdriver|splash|prerender|rendertron|lighthouse|chrome-lighthouse|pagespeed|gtmetrix|ptst\/|electron\/.*\bcrawler|browserless|zenrows|scrapingbee|scraperapi|brightdata|apify|nightmare|cypress/i),

  // --- generic -------------------------------------------------------------
  S("generic", "generic", /\b(?:bot|crawler|spider|scraper|crawl|fetcher|archiver|indexer|monitor(?:ing)?|checker|validator|preview)\b|[a-z](?:bot|crawler|spider)\b|archive\.org|ia_archiver|uptime|pingdom|statuscake|site24x7|newrelic|datadog/),
];

// Upper-case variant of the generic rule, case-insensitive but with word
// boundaries so phone models like "CUBOT" don't trip it.
const GENERIC_CI = /\b(?:bot|crawler|spider|scraper)\b|(?:bot|crawler|spider)[\/;\s)]/i;

export function classifyUA(ua) {
  if (!ua || !ua.trim()) return { cat: "tool", name: "empty-ua" };
  ua = ua.replace(/cubot/gi, "phone"); // Cubot phones are not bots
  for (const s of UA_SIGNATURES) if (s.re.test(ua)) return { cat: s.cat, name: s.name };
  if (GENERIC_CI.test(ua)) return { cat: "generic", name: "generic" };
  // A "Mozilla" UA with no rendering engine token is not a browser.
  if (!/mozilla\//i.test(ua)) return { cat: "tool", name: "non-browser-ua" };
  if (!/applewebkit|gecko|trident|presto|goanna/i.test(ua)) return { cat: "tool", name: "no-engine" };
  return null;
}

// Search engines we can verify with forward-confirmed reverse DNS.
export const VERIFY_DOMAINS = {
  googlebot: [".googlebot.com", ".google.com", ".googleusercontent.com"],
  bingbot: [".search.msn.com"],
  applebot: [".applebot.apple.com"],
  yandex: [".yandex.ru", ".yandex.net", ".yandex.com"],
  baidu: [".baidu.com", ".baidu.jp"],
  yahoo: [".crawl.yahoo.net"],
  "misc-search": [".naver.com", ".sogou.com", ".mojeek.com", ".qwant.com"],
};

// Egress / crawler ranges of web-filter and security vendors. These are
// published or widely documented ranges, best-effort: real users behind
// a vendor's cloud proxy egress from some of them too, which is why the
// default treats them as high risk (harder proof of work, stricter checks)
// rather than an outright block. Set `networks: { filter: "block" }` to block.
export const FILTER_NETWORKS = [
  // Cisco Umbrella / OpenDNS / Cisco Secure Access
  { cidr: "146.112.0.0/16", label: "cisco-umbrella" },
  { cidr: "151.186.0.0/16", label: "cisco-umbrella" },
  { cidr: "155.190.0.0/16", label: "cisco-secure-access" },
  { cidr: "208.67.216.0/21", label: "cisco-opendns" },
  { cidr: "208.69.32.0/21", label: "cisco-opendns" },
  { cidr: "67.215.64.0/19", label: "cisco-opendns" },
  { cidr: "204.194.232.0/21", label: "cisco-opendns" },
  { cidr: "185.60.84.0/22", label: "cisco-opendns" },
  { cidr: "2620:119::/32", label: "cisco-opendns" },
  { cidr: "2a04:e4c0::/29", label: "cisco-opendns" },
  // Zscaler cloud
  { cidr: "165.225.0.0/17", label: "zscaler" },
  { cidr: "165.225.192.0/18", label: "zscaler" },
  { cidr: "147.161.128.0/17", label: "zscaler" },
  { cidr: "136.226.0.0/16", label: "zscaler" },
  { cidr: "104.129.192.0/20", label: "zscaler" },
  { cidr: "185.46.212.0/22", label: "zscaler" },
  { cidr: "199.168.148.0/22", label: "zscaler" },
  { cidr: "137.83.128.0/18", label: "zscaler" },
  { cidr: "170.85.0.0/16", label: "zscaler" },
  // Palo Alto Networks Prisma / Cortex Xpanse scanners
  { cidr: "137.83.192.0/18", label: "paloalto" },
  { cidr: "205.210.31.0/24", label: "paloalto-xpanse" },
  { cidr: "198.235.24.0/24", label: "paloalto-xpanse" },
  // Censys / Shodan style internet-wide scanners
  { cidr: "162.142.125.0/24", label: "censys" },
  { cidr: "167.94.138.0/24", label: "censys" },
  { cidr: "167.94.145.0/24", label: "censys" },
  { cidr: "167.94.146.0/24", label: "censys" },
  { cidr: "167.248.133.0/24", label: "censys" },
  { cidr: "199.45.154.0/23", label: "censys" },
  { cidr: "206.168.34.0/24", label: "censys" },
];
