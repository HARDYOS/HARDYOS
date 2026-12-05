import { useState } from "react";
import { ActivityIcon, GlobeIcon, GridIcon, NetworkIcon, PlusIcon, ShieldIcon, StorageIcon } from "../../icons";
import { type AppProps } from "../../shell";
import { AppLayout, Loading, PageHeader, SideNav, ErrorBox } from "../../ui";
import { useClusterStatus } from "../../cluster/scope";
import { AddServer, CreateOrJoin } from "./Join";
import { Nodes } from "./Nodes";
import { Overview } from "./Overview";
import { Witness } from "./Witness";
import { HAPanel } from "./ha";
import { ClusterStorage } from "./storage";
import "../../cluster/cluster.css";

/**
 * The Cluster app (phase 8 part A): overview (servers, quorum, leader,
 * control paths, witness), servers (leave, remove), adding a server and
 * the witness; Storage (part B: the storage server, targets and exports,
 * shared folders, snapshots, data modes, the storage network) and
 * Workloads and HA (part C: placements, moves, HA policies, fencing).
 */
export default function ClusterApp({ args }: AppProps) {
  const status = useClusterStatus();
  const [section, setSection] = useState(args?.section ?? "overview");
  if (status.isLoading) return <Loading />;
  if (status.error) return <ErrorBox error={status.error} onRetry={() => status.refetch()} />;
  const st = status.data!;
  if (!st.member) {
    return (
      <div className="app-pad">
        <PageHeader title="Cluster" subtitle="Join several HardlineOS servers into one: one desktop, shared storage, high availability." />
        <CreateOrJoin />
      </div>
    );
  }
  const items = [
    { id: "overview", label: "Overview", icon: <GridIcon size={16} /> },
    { id: "nodes", label: "Servers", icon: <NetworkIcon size={16} /> },
    { id: "storage", label: "Storage", icon: <StorageIcon size={16} /> },
    { id: "ha", label: "Workloads and HA", icon: <ActivityIcon size={16} /> },
    { id: "add", label: "Add server", icon: <PlusIcon size={16} /> },
    { id: "witness", label: "Witness", icon: <ShieldIcon size={16} /> },
  ];
  return (
    <AppLayout
      nav={
        <SideNav
          label="Cluster sections"
          items={items}
          active={section}
          onSelect={setSection}
          footer={
            <div className="small muted" style={{ padding: 10 }}>
              <GlobeIcon size={12} /> {st.name}
            </div>
          }
        />
      }
    >
      {section === "overview" && <Overview st={st} />}
      {section === "nodes" && <Nodes st={st} />}
      {section === "storage" && <ClusterStorage />}
      {section === "ha" && <HAPanel />}
      {section === "add" && <AddServer st={st} />}
      {section === "witness" && <Witness st={st} />}
    </AppLayout>
  );
}
