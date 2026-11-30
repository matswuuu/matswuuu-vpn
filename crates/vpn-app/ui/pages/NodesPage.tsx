import { useState } from "react";
import { api, type NodeItem } from "../api";
import { q, useApp, useSession } from "../context";
import {
  Action,
  Actions,
  Card,
  Divider,
  EmptyState,
  ExtendedFab,
  ListItem,
  Page,
  SegmentedButton,
  useLayout,
} from "../m3/components";
import { ConnectorPanel, useConnectorState } from "./ConnectorPanel";
import { InstallPanel, useInstallState } from "./InstallPanel";
import { TunnelCard } from "./TunnelCard";

type Tool = "none" | "install" | "connector";

export function NodesPage({ hidden }: { hidden: boolean }) {
  const session = useSession();
  const { run, confirmRun, busy, editNode } = useApp();
  const { narrow } = useLayout();
  // The node a tool is open on: installs and connectors act on it.
  const [current, setCurrent] = useState<string | null>(null);
  const [tool, setTool] = useState<Tool>("none");
  // Kept here so the forms survive switching nodes and pages.
  const install = useInstallState();
  const connector = useConnectorState();
  if (!session) return <Page title="Nodes" hidden={hidden} />;

  const remove = (node: NodeItem) =>
    confirmRun(
      {
        title: "Delete node",
        text: `Forget the node ${q(node.name)} on the vpn-server? Nothing changes on the node itself.${
          node.users > 0
            ? ` Its ${node.users} user(s) are forgotten too, but keep working until removed from the node.`
            : ""
        }`,
        ok: "Delete",
      },
      `Deleting node ${node.name}…`,
      () => api.deleteNode(node.id),
    );

  const tools: Tool[] = ["install", "connector"];
  return (
    <Page
      title="Nodes"
      hidden={hidden}
      fab={
        <ExtendedFab icon="add" onClick={() => editNode(null)}>
          Add node
        </ExtendedFab>
      }
    >
      <TunnelCard />
      {session.nodes.length === 0 && (
        <Card>
          <EmptyState icon="dns">
            No nodes yet. Add one with its address and an SSH key or password; the vpn-server connects to it.
          </EmptyState>
        </Card>
      )}
      {session.nodes.map((node) => {
        const isCurrent = node.id === current;
        const open = isCurrent && tool !== "none";
        return (
          <Card key={node.id} roomy>
            <ListItem icon="dns" headline={node.name} supporting={node.subtitle} tags={node.local ? ["This server"] : []} />
            <Actions>
              <Action
                narrow={narrow}
                icon="networkCheck"
                label="Check connection"
                onClick={() => void run(`Connecting to ${node.name}…`, () => api.checkNode(node.id))}
              >
                Check
              </Action>
              <Action narrow={narrow} icon="edit" onClick={() => editNode(node)}>
                Edit
              </Action>
              <Action narrow={narrow} icon="delete" destructive onClick={() => remove(node)}>
                Delete
              </Action>
            </Actions>
            <SegmentedButton
              label={`Tools for ${node.name}`}
              options={narrow ? ["Install", "Connect"] : ["Install protocol", "Add connector"]}
              selected={isCurrent ? tools.indexOf(tool) : -1}
              onSelect={(i) => {
                const t = tools[i]!;
                if (isCurrent && tool === t) setTool("none");
                else {
                  setCurrent(node.id);
                  setTool(t);
                }
              }}
            />
            {open && <Divider />}
            {open && tool === "install" && <InstallPanel node={node} state={install} disabled={busy} />}
            {open && tool === "connector" && (
              <ConnectorPanel node={node} nodes={session.nodes} state={connector} disabled={busy} />
            )}
          </Card>
        );
      })}
    </Page>
  );
}
