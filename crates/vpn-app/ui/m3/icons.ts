// Material Symbols (Outlined, weight 400; Apache-2.0, github.com/google/material-design-icons);
// hub, fit_screen and auto_arrange are drawn for this app in the same style.
// Protocol logos, single-colour so they tint like the rest: xray from XTLS/Xray-docs-next,
// singbox from SagerNet/sing-box (its box, faces shaded by opacity), amneziawg from
// amnezia-vpn/amnezia-client (the mono mark).
import add from "../icons/add.svg";
import admin from "../icons/admin_panel_settings.svg";
import altRoute from "../icons/alt_route.svg";
import arrowBack from "../icons/arrow_back.svg";
import autoArrange from "../icons/auto_arrange.svg";
import check from "../icons/check.svg";
import close from "../icons/close.svg";
import cloud from "../icons/cloud.svg";
import cloudFill from "../icons/cloud_fill.svg";
import copy from "../icons/content_copy.svg";
import del from "../icons/delete.svg";
import devices from "../icons/devices.svg";
import dns from "../icons/dns.svg";
import dnsFill from "../icons/dns_fill.svg";
import download from "../icons/download.svg";
import edit from "../icons/edit.svg";
import error from "../icons/error.svg";
import expandLess from "../icons/expand_less.svg";
import expandMore from "../icons/expand_more.svg";
import fitScreen from "../icons/fit_screen.svg";
import group from "../icons/group.svg";
import groupFill from "../icons/group_fill.svg";
import hub from "../icons/hub.svg";
import hubFill from "../icons/hub_fill.svg";
import info from "../icons/info.svg";
import key from "../icons/key.svg";
import link from "../icons/link.svg";
import login from "../icons/login.svg";
import logout from "../icons/logout.svg";
import newReleases from "../icons/new_releases.svg";
import networkCheck from "../icons/network_check.svg";
import password from "../icons/password.svg";
import person from "../icons/person.svg";
import power from "../icons/power_settings_new.svg";
import qrCode from "../icons/qr_code_2.svg";
import remove from "../icons/remove.svg";
import rocket from "../icons/rocket_launch.svg";
import route from "../icons/route.svg";
import rss from "../icons/rss_feed.svg";
import rssFill from "../icons/rss_feed_fill.svg";
import settings from "../icons/settings.svg";
import settingsEthernet from "../icons/settings_ethernet.svg";
import settingsFill from "../icons/settings_fill.svg";
import sync from "../icons/sync.svg";
import terminal from "../icons/terminal.svg";
import visibility from "../icons/visibility.svg";
import visibilityOff from "../icons/visibility_off.svg";
import vpnLock from "../icons/vpn_lock.svg";
import arrowDownward from "../icons/arrow_downward.svg";
import arrowUpward from "../icons/arrow_upward.svg";
import brightnessAuto from "../icons/brightness_auto.svg";
import checkCircle from "../icons/check_circle.svg";
import chevronRight from "../icons/chevron_right.svg";
import darkMode from "../icons/dark_mode.svg";
import home from "../icons/home.svg";
import homeFill from "../icons/home_fill.svg";
import language from "../icons/language.svg";
import lightMode from "../icons/light_mode.svg";
import locationOn from "../icons/location_on.svg";
import moreVert from "../icons/more_vert.svg";
import shieldLock from "../icons/shield_lock.svg";
import speed from "../icons/speed.svg";
import swapVert from "../icons/swap_vert.svg";
import timer from "../icons/timer.svg";
import translate from "../icons/translate.svg";
import wifiOff from "../icons/wifi_off.svg";
import amneziawg from "../icons/amneziawg.svg";
import singbox from "../icons/singbox.svg";
import xray from "../icons/xray.svg";

export const Icons = {
  add,
  admin,
  altRoute,
  arrowBack,
  autoArrange,
  check,
  close,
  cloud,
  cloudFill,
  copy,
  delete: del,
  devices,
  dns,
  dnsFill,
  download,
  edit,
  error,
  expandLess,
  expandMore,
  fitScreen,
  group,
  groupFill,
  hub,
  hubFill,
  info,
  key,
  link,
  login,
  logout,
  networkCheck,
  newReleases,
  password,
  person,
  power,
  qrCode,
  remove,
  rocket,
  route,
  rss,
  rssFill,
  settings,
  settingsEthernet,
  settingsFill,
  sync,
  terminal,
  visibility,
  visibilityOff,
  vpnLock,
  arrowDownward,
  arrowUpward,
  brightnessAuto,
  checkCircle,
  chevronRight,
  darkMode,
  home,
  homeFill,
  language,
  lightMode,
  locationOn,
  moreVert,
  shieldLock,
  speed,
  swapVert,
  timer,
  translate,
  wifiOff,
  amneziawg,
  singbox,
  xray,
} as const;

export type IconName = keyof typeof Icons;

/** A protocol's logo; NaïveProxy has none, so it gets the generic VPN icon. */
export function protocolIcon(p: { xray: boolean; singbox: boolean; amneziawg: boolean }): IconName {
  return p.xray ? "xray" : p.singbox ? "singbox" : p.amneziawg ? "amneziawg" : "vpnLock";
}
