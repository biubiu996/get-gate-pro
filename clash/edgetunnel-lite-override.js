/**
 * Clash Verge Rev / Clash Party 专用轻量覆写脚本 (专治 edgetunnel 订阅导入卡顿与 DNS 泄露)
 *
 * 适用场景:
 *   当你在 Clash Verge Rev / Clash Party 中直接导入 edgetunnel 后台生成的 Clash 订阅
 *   (通常经 SUBAPI 转换后高达 1.2MB / 20,000 行内联规则 + 100+ 节点 load-balance 狂扫) 时,
 *   将本脚本添加为该订阅的「覆写脚本 (Script)」即可瞬间解决:
 *   1. 清空 20,000 行臃肿内联规则, 替换为 MetaCubeX 官方 .mrs 二进制规则集 (内存减半、秒导入)
 *   2. 将灾难性的大池 load-balance 改为低频懒加载 url-test (lazy: true, interval: 600), 杜绝卡死与串 IP
 *   3. 按地区精简过量节点 (每地区最多留前 10 个), 避免 Clash UI 渲染卡顿
 *   4. 修复原订阅国内 DNS 泄露 -> 海外域名强制加密 DoH (1.1.1.1 / 1.0.0.1 / dns.google) 走代理
 *   5. 微信 / 腾讯 / 国内银行 / 三大运营商营业厅 + 自定义私有域名走直连与 fake-ip-filter, 解决微信图片转圈
 *   6. 关闭 store-fake-ip (消除 macOS APFS 40ms 同步延迟), 设置蜂窝友好的 tun.mtu: 1400
 */

// 按需填写你的私有直连域名 (根域名即可, 自动匹配所有子域名)
const CUSTOM_DIRECT_DOMAINS = [
  // "example.internal",
];

const MAX_NODES_PER_GROUP = 10;

function main(config) {
  if (!config || !Array.isArray(config.proxies) || config.proxies.length === 0) {
    return config;
  }

  // 1. 精简过量同区节点 (防止 250+ 节点拖垮客户端 UI)
  const regionCounter = new Map();
  const keptProxies = [];
  for (const p of config.proxies) {
    if (!p || !p.name) continue;
    const prefix = String(p.name).split("-")[0] || "OTHER";
    const count = regionCounter.get(prefix) || 0;
    if (count >= MAX_NODES_PER_GROUP) continue;
    regionCounter.set(prefix, count + 1);
    keptProxies.push(p);
  }
  config.proxies = keptProxies;
  const allNames = keptProxies.map((p) => p.name);

  const AI_UNSUPPORTED_RE = /俄罗斯|伊朗|白俄罗斯|朝鲜|叙利亚|古巴|委内瑞拉|香港|澳门|中国|(?<![A-Z])(RU|IR|BY|KP|SY|CU|VE|HK|MO|CN)(?![A-Z])/i;
  const STREAM_UNSUPPORTED_RE = /俄罗斯|伊朗|白俄罗斯|朝鲜|叙利亚|古巴|中国|(?<![A-Z])(RU|IR|BY|KP|SY|CU|CN)(?![A-Z])/i;

  const pickBy = (re) => allNames.filter((n) => re.test(n));
  const aiNames = allNames.filter((n) => !AI_UNSUPPORTED_RE.test(n));
  const streamNames = allNames.filter((n) => !STREAM_UNSUPPORTED_RE.test(n));
  const jp = pickBy(/日本|JP|Tokyo/i);
  const kr = pickBy(/韩国|KR|Seoul/i);
  const sg = pickBy(/新加坡|狮城|SG|台湾|TW/i);
  const us = pickBy(/美国|US|加拿大|CA|墨西哥|MX/i);
  const eu = pickBy(/英国|GB|UK|德国|DE|法国|FR|荷兰|NL|意大利|IT|瑞士|CH|瑞典|SE|罗马尼亚|RO|拉脱维亚|LV|乌克兰|UA/i);
  const sea = pickBy(/泰国|TH|越南|VN|印度尼西亚|印尼|ID|澳大利亚|AU|阿联酋|AE/i);

  const regionGroups = [];
  const regionNames = [];
  for (const [name, list] of [
    ["🇯🇵 日本优选", jp],
    ["🇰🇷 韩国优选", kr],
    ["🇸🇬 新加坡/台湾", sg],
    ["🇺🇸 北美优选", us],
    ["🇪🇺 欧洲优选", eu],
    ["🌏 东南亚/澳新", sea],
  ]) {
    if (list.length > 0) {
      regionGroups.push({
        name,
        type: "url-test",
        url: "https://cp.cloudflare.com/generate_204",
        interval: 600,
        tolerance: 80,
        lazy: true,
        proxies: list,
      });
      regionNames.push(name);
    }
  }

  const asiaTop = [...jp, ...sg, ...kr].slice(0, 12);
  const autoList = asiaTop.length > 0 ? asiaTop : (aiNames.length > 0 ? aiNames : allNames).slice(0, 12);
  const dnsList = autoList.slice(0, 6);

  // 2. 重建清爽分组 (全国家保留在节点选择, 不支持 AI/流媒体的受限国家绝不分配到 AI/流媒体组)
  config["proxy-groups"] = [
    {
      name: "🚀 节点选择",
      type: "select",
      proxies: ["⚡ 自动优选", ...regionNames, "🎯 全球直连", ...allNames],
    },
    {
      name: "⚡ 自动优选",
      type: "url-test",
      url: "https://cp.cloudflare.com/generate_204",
      interval: 600,
      tolerance: 80,
      lazy: false,
      proxies: autoList,
    },
    {
      name: "🤖 AI & Antigravity",
      type: "select",
      proxies: [
        ...regionNames.filter((n) => /北美|日本|韩国|新加坡|欧洲|东南亚/.test(n)),
        "⚡ 自动优选",
        ...(aiNames.length > 0 ? aiNames : allNames).slice(0, 15),
      ],
    },
    {
      name: "📺 国际流媒体",
      type: "select",
      proxies: [
        "⚡ 自动优选",
        ...regionNames,
        ...(streamNames.length > 0 ? streamNames : allNames).slice(0, 20),
      ],
    },
    {
      name: "🍎 Apple 服务",
      type: "select",
      proxies: ["🎯 全球直连", "🚀 节点选择", "⚡ 自动优选"],
    },
    ...regionGroups,
    { name: "🎯 全球直连", type: "select", proxies: ["DIRECT"] },
    { name: "🛡️ 广告拦截", type: "select", proxies: ["REJECT", "DIRECT"] },
    { name: "🐟 漏网之鱼", type: "select", proxies: ["🚀 节点选择", "🎯 全球直连"] },
    {
      name: "🛰️ DNS-海外通道",
      type: "fallback",
      hidden: true,
      url: "https://www.gstatic.com/generate_204",
      "expected-status": 204,
      interval: 300,
      timeout: 4000,
      lazy: false,
      proxies: dnsList,
    },
  ];

  // 3. 核心性能与防卡顿参数
  config.ipv6 = false;
  config["unified-delay"] = true;
  config["tcp-concurrent"] = true;
  config["find-process-mode"] = "strict";
  config.profile = { "store-selected": true, "store-fake-ip": false };
  config.tun = Object.assign({}, config.tun || {}, {
    enable: true,
    stack: "mixed",
    "auto-route": true,
    "auto-detect-interface": true,
    "dns-hijack": ["any:53", "tcp://any:53"],
    "route-exclude-address": ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"],
    mtu: 1400,
  });

  // 4. 零 DNS 泄露 + 微信/国内银行直连 DNS 架构
  const cnDoh = ["https://223.5.5.5/dns-query", "https://doh.pub/dns-query"];
  const overseasDoh = [
    "https://1.1.1.1/dns-query#🛰️ DNS-海外通道&disable-qtype-64=true&disable-qtype-65=true",
    "https://1.0.0.1/dns-query#🛰️ DNS-海外通道&disable-qtype-64=true&disable-qtype-65=true",
    "https://dns.google/dns-query#🛰️ DNS-海外通道&disable-qtype-64=true&disable-qtype-65=true",
  ];
  const wechat = [
    "weixin.qq.com", "wx.qq.com", "wechat.com", "weixin.com", "servicewechat.com",
    "qpic.cn", "qlogo.cn", "tenpay.com", "cdn-go.cn", "smtcdns.com", "smtcdns.net",
  ];
  const banks = [
    "10086.cn", "chinamobile.com", "10010.com", "chinaunicom.cn", "189.cn",
    "chinatelecom.com.cn", "95516.com", "unionpay.com", "icbc.com.cn", "ccb.com",
    "abchina.com", "boc.cn", "bankcomm.com", "cmbchina.com", "psbc.com", "pingan.com",
  ];
  const nsPolicy = {
    "rule-set:geosite_private,geosite_tencent,geosite_alibaba,geosite_bytedance,geosite_apple_cn,geosite_microsoft_cn,geosite_cn": cnDoh,
  };
  for (const d of [...CUSTOM_DIRECT_DOMAINS, ...wechat, ...banks]) {
    nsPolicy[`+.${d}`] = cnDoh;
  }

  config.dns = {
    enable: true,
    ipv6: false,
    "enhanced-mode": "fake-ip",
    "fake-ip-range": "198.18.0.1/16",
    "fake-ip-filter-mode": "blacklist",
    "respect-rules": true,
    "default-nameserver": ["223.5.5.5", "119.29.29.29"],
    "proxy-server-nameserver": cnDoh,
    "direct-nameserver": cnDoh,
    "direct-nameserver-follow-policy": false,
    nameserver: overseasDoh,
    "nameserver-policy": nsPolicy,
    "fake-ip-filter": [
      "+.lan", "+.local", "+.localdomain", "+.home.arpa",
      ...CUSTOM_DIRECT_DOMAINS.map((d) => `+.${d}`),
      ...wechat.map((d) => `+.${d}`),
      ...banks.map((d) => `+.${d}`),
      "+.qq.com", "+.gtimg.com", "+.alipay.com", "+.taobao.com", "+.jd.com",
      "localhost.ptlogin2.qq.com", "localhost.work.weixin.qq.com",
      "time.*.com", "ntp.*.com", "dns.msftncsi.com", "captive.apple.com",
    ],
  };

  // 5. 替换 20,000 行内联规则为官方 .mrs 二进制规则集
  const mcx = "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo";
  const mrsD = (u, p) => ({ type: "http", behavior: "domain", format: "mrs", interval: 86400, url: u, path: p });
  const mrsI = (u, p) => ({ type: "http", behavior: "ipcidr", format: "mrs", interval: 86400, url: u, path: p });
  const ymlC = (u, p) => ({ type: "http", behavior: "classical", format: "yaml", interval: 86400, url: u, path: p });

  config["rule-providers"] = {
    geosite_private: mrsD(`${mcx}/geosite/private.mrs`, "./ruleset/geosite_private.mrs"),
    geoip_private: mrsI(`${mcx}/geoip/private.mrs`, "./ruleset/geoip_private.mrs"),
    wechat_rules: ymlC("https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/WeChat/WeChat.yaml", "./ruleset/wechat_rules.yaml"),
    geosite_tencent: mrsD(`${mcx}/geosite/tencent.mrs`, "./ruleset/geosite_tencent.mrs"),
    geosite_alibaba: mrsD(`${mcx}/geosite/alibaba.mrs`, "./ruleset/geosite_alibaba.mrs"),
    geosite_bytedance: mrsD(`${mcx}/geosite/bytedance.mrs`, "./ruleset/geosite_bytedance.mrs"),
    geosite_apple_cn: mrsD(`${mcx}/geosite/apple-cn.mrs`, "./ruleset/geosite_apple_cn.mrs"),
    geosite_microsoft_cn: mrsD(`${mcx}/geosite/microsoft@cn.mrs`, "./ruleset/geosite_microsoft_cn.mrs"),
    geosite_cn: mrsD(`${mcx}/geosite/cn.mrs`, "./ruleset/geosite_cn.mrs"),
    geoip_cn: mrsI(`${mcx}/geoip/cn.mrs`, "./ruleset/geoip_cn.mrs"),
    awavenue_ads: mrsD("https://cdn.jsdelivr.net/gh/TG-Twilight/AWAvenue-Ads-Rule@main/Filters/AWAvenue-Ads-Rule-Clash.mrs", "./ruleset/awavenue_ads.mrs"),
    geosite_ai_noncn: mrsD(`${mcx}/geosite/category-ai-!cn.mrs`, "./ruleset/geosite_ai_noncn.mrs"),
    geosite_gfw: mrsD(`${mcx}/geosite/gfw.mrs`, "./ruleset/geosite_gfw.mrs"),
    geosite_noncn: mrsD(`${mcx}/geosite/geolocation-!cn.mrs`, "./ruleset/geosite_noncn.mrs"),
  };

  config.rules = [
    ...CUSTOM_DIRECT_DOMAINS.map((d) => `DOMAIN-SUFFIX,${d},🎯 全球直连`),
    "RULE-SET,geosite_private,🎯 全球直连",
    "RULE-SET,geoip_private,🎯 全球直连,no-resolve",
    "PROCESS-NAME,WeChat,🎯 全球直连",
    "PROCESS-NAME,WeChat.exe,🎯 全球直连",
    "PROCESS-NAME,WeChatAppEx,🎯 全球直连",
    "PROCESS-NAME,WeCom,🎯 全球直连",
    "PROCESS-NAME,QQ,🎯 全球直连",
    ...wechat.map((d) => `DOMAIN-SUFFIX,${d},🎯 全球直连`),
    "RULE-SET,wechat_rules,🎯 全球直连",
    "RULE-SET,geosite_tencent,🎯 全球直连",
    ...banks.map((d) => `DOMAIN-SUFFIX,${d},🎯 全球直连`),
    "RULE-SET,awavenue_ads,🛡️ 广告拦截",
    "DOMAIN-KEYWORD,antigravity,🤖 AI & Antigravity",
    "DOMAIN,cloudcode-pa.googleapis.com,🤖 AI & Antigravity",
    "DOMAIN,generativelanguage.googleapis.com,🤖 AI & Antigravity",
    "RULE-SET,geosite_ai_noncn,🤖 AI & Antigravity",
    "RULE-SET,geosite_alibaba,🎯 全球直连",
    "RULE-SET,geosite_bytedance,🎯 全球直连",
    "RULE-SET,geosite_apple_cn,🍎 Apple 服务",
    "RULE-SET,geosite_microsoft_cn,🎯 全球直连",
    "RULE-SET,geosite_gfw,🚀 节点选择",
    "RULE-SET,geosite_noncn,🚀 节点选择",
    "RULE-SET,geosite_cn,🎯 全球直连",
    "RULE-SET,geoip_cn,🎯 全球直连",
    "MATCH,🐟 漏网之鱼",
  ];

  return config;
}
