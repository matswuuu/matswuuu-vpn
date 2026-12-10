// `ru`.
import type { MessageKey } from "../en";
import type { Message } from "../types";
import { accounts } from "./accounts";
import { common } from "./common";
import { forms } from "./forms";
import { home } from "./home";
import { network } from "./network";
import { nodes } from "./nodes";
import { settings } from "./settings";
import { speedtest } from "./speedtest";
import { workspace } from "./workspace";

export const ru: Record<MessageKey, Message> = {
  ...common,
  ...settings,
  ...home,
  ...workspace,
  ...speedtest,
  ...network,
  ...nodes,
  ...forms,
  ...accounts,
};
