export const ADAPTIVE_SSD_PROFILE = "adaptive-ssd/1";
export const KIMI_K3_MODEL = "k3";
export const KIMI_CLIENT_VERSION = "2.11.1";
/** New adaptive SSD runs produce the current version; readers also accept completed 2.7.2 reports. */
export const KIMI_PROFILE_CLIENT_VERSIONS = ["2.7.2", KIMI_CLIENT_VERSION] as const;
