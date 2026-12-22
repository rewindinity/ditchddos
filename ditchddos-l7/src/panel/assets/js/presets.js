import { t } from "./i18n.js";
// Names of the XDP drop counters, by the slot names the nodes report.
const DROP_NAMES = {
  malformed: t("Malformed packets"),
  ditchddos: t("Bans from the WAF"),
  ratelimit: t("Bans from rate limits"),
  manual: t("Manual bans"),
  manual_block: t("Blocked subnets"),
  geoblock: t("Geoblocking"),
  malicious: t("Malicious networks"),
  anti_amp: t("Anti-amplification"),
  tls_anomaly: t("TLS anomalies"),
  quic_anomaly: t("QUIC anomalies"),
  synflood: t("SYN floods"),
  icmp: t("ICMP floods"),
  fragment: t("Fragment attacks"),
  l4_anomaly: t("Protocol anomalies"),
  byte_rate: t("Bandwidth limit"),
  asn: t("Networks by AS"),
  synproxy: t("SYN proxy: budget and bad cookies"),
  firewall: t("Host firewall"),
  protocol: t("Service filters"),
  tcp_state: t("TCP state"),
  target: t("Lists of a protected target"),
  signature: t("Packet signatures"),
};

export const dropName = (slot) => DROP_NAMES[slot] ?? slot;

export const PRESET_SWITCHES = {
  geoip: ["preset_geoblock", t("Geoblocking")],
  malicious: ["preset_malicious", t("Malicious networks")],
  asn: ["preset_asn", t("Networks by AS")],
};
