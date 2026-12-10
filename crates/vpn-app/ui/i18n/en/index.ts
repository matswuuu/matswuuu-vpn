// English (US): the source of every key; other languages fall back to it.
import { accounts } from "./accounts";
import { common } from "./common";
import { forms } from "./forms";
import { home } from "./home";
import { network } from "./network";
import { nodes } from "./nodes";
import { settings } from "./settings";
import { speedtest } from "./speedtest";
import { workspace } from "./workspace";

export const en = { ...common, ...settings, ...home, ...workspace, ...speedtest, ...network, ...nodes, ...forms, ...accounts };

export type MessageKey = keyof typeof en;
