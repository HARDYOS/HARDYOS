import { useState } from "react";
import { initials } from "../../format";
import { BellIcon, BucketIcon, CalendarIcon, CpuIcon, DocumentIcon, DomainIcon, FolderIcon, GlobeIcon, GpuIcon, GridIcon, KeyIcon, LayersIcon, LockIcon, MailIcon, NetworkIcon, PhotoIcon, PowerIcon, RefreshIcon, ShareIcon, ShieldIcon, UsersIcon } from "../../icons";
import { type AppProps, useShell } from "../../shell";
import { AppLayout, PageHeader, SideNav } from "../../ui";
import { AuditLog } from "../shared";
import { AccountRequests } from "./AccountRequests";
import { Backup } from "./Backup";
import { DateTime } from "./DateTime";
import { DocumentSigning } from "./DocumentSigning";
import { Domain } from "./Domain";
import { FileServices } from "./FileServices";
import { DevicesView } from "../vms/devices";
import { ReplicationPage } from "../backup/replication";
import { Hardware } from "./Hardware";
import { Hostnames } from "./Hostnames";
import { Mail } from "./Mail";
import { NetBirdStandby } from "./NetBirdStandby";
import { Network } from "./Network";
import { Office } from "./Office";
import { Notifications } from "./Notifications";
import { UPS } from "./UPS";
import { SharedFolders } from "./SharedFolders";
import { SignIn } from "./SignIn";
import { TerminalSwitch } from "./TerminalSwitch";
import { Overview } from "./Overview";
import { Photos } from "./Photos";
import { S3Storage } from "./S3Storage";
import { RemoteAccess } from "./RemoteAccess";
import { Updates } from "./Updates";
import { TwoFactorPolicyCard, Users } from "./Users";

export const SECTIONS = [
  { id: "overview", label: "Overview", icon: <GridIcon size={16} /> },
  { id: "users", label: "Users & Groups", icon: <UsersIcon size={16} /> },
  { id: "account-requests", label: "Account requests", icon: <UsersIcon size={16} /> },
  { id: "domain", label: "Domain", icon: <DomainIcon size={16} /> },
  { id: "signin", label: "Sign-in (OIDC)", icon: <KeyIcon size={16} /> },
  { id: "shares", label: "Shared Folders", icon: <FolderIcon size={16} /> },
  { id: "files", label: "File Services", icon: <ShareIcon size={16} /> },
  { id: "office", label: "Office", icon: <DocumentIcon size={16} /> },
  { id: "signing", label: "Document signing", icon: <KeyIcon size={16} /> },
  { id: "network", label: "Network", icon: <NetworkIcon size={16} /> },
  { id: "remote", label: "Remote Access", icon: <GlobeIcon size={16} /> },
  { id: "hostnames", label: "Hostnames", icon: <LockIcon size={16} /> },
  { id: "netbird-standby", label: "NetBird Standby", icon: <LayersIcon size={16} /> },
  { id: "mail", label: "Mail", icon: <MailIcon size={16} /> },
  { id: "photos", label: "Photos", icon: <PhotoIcon size={16} /> },
  { id: "s3", label: "S3 Storage", icon: <BucketIcon size={16} /> },
  { id: "time", label: "Date & Time", icon: <CalendarIcon size={16} /> },
  { id: "hardware", label: "Hardware", icon: <CpuIcon size={16} /> },
  { id: "devices", label: "Devices & GPUs", icon: <GpuIcon size={16} /> },
  { id: "ups", label: "UPS", icon: <PowerIcon size={16} /> },
  { id: "notifications", label: "Notifications", icon: <BellIcon size={16} /> },
  { id: "updates", label: "Updates", icon: <RefreshIcon size={16} /> },
  { id: "backup", label: "Backup & Restore", icon: <LayersIcon size={16} /> },
  { id: "replication", label: "Replication", icon: <ShareIcon size={16} /> },
  { id: "security", label: "Security", icon: <ShieldIcon size={16} /> },
];

export default function ControlPanel({ args }: AppProps) {
  const { user } = useShell();
  const [section, setSection] = useState(args?.section ?? "overview");
  const name = user.displayName || user.username;

  return (
    <AppLayout
      nav={
        <SideNav
          label="Control Panel sections"
          items={SECTIONS}
          active={section}
          onSelect={setSection}
          footer={
            <div className="row" style={{ padding: 10, borderRadius: 10, background: "var(--hos-surface)" }}>
              <span className="avatar">{initials(name)}</span>
              <div style={{ display: "flex", flexDirection: "column", minWidth: 0 }}>
                <strong className="small">{name}</strong>
                <span className="small muted">{user.role === "admin" ? "Administrator" : "User"}</span>
              </div>
            </div>
          }
        />
      }
    >
      {section === "overview" && <Overview onNavigate={setSection} />}
      {section === "users" && <Users />}
      {section === "account-requests" && <AccountRequests />}
      {section === "domain" && <Domain />}
      {section === "signin" && <SignIn />}
      {section === "shares" && <SharedFolders admin={user.role === "admin"} />}
      {section === "files" && <FileServices admin={user.role === "admin"} />}
      {section === "office" && <Office />}
      {section === "signing" && <DocumentSigning />}
      {section === "network" && <Network />}
      {section === "remote" && <RemoteAccess />}
      {section === "hostnames" && <Hostnames />}
      {section === "netbird-standby" && <NetBirdStandby />}
      {section === "mail" && <Mail />}
      {section === "photos" && <Photos />}
      {section === "s3" && <S3Storage />}
      {section === "time" && <DateTime />}
      {section === "hardware" && <Hardware />}
      {section === "devices" && <DevicesView />}
      {section === "ups" && <UPS />}
      {section === "notifications" && <Notifications />}
      {section === "updates" && <Updates />}
      {section === "backup" && <Backup />}
      {section === "replication" && <ReplicationPage />}
      {section === "security" && (
        <>
          <PageHeader title="Security" subtitle="Who can do what, and every sign-in and change to the system, newest first." />
          <TwoFactorPolicyCard />
          <TerminalSwitch />
          <AuditLog />
        </>
      )}
    </AppLayout>
  );
}
