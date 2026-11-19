import { Link, useRouterState } from "@tanstack/react-router";
import {
  LayoutDashboard,
  Radar,
  Bug,
  Gauge,
  History,
  FileText,
  Settings,
  ShieldCheck,
} from "lucide-react";
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
} from "@/components/ui/sidebar";
import { useSettings, isZapConfigured } from "@/lib/store";

const main = [
  { title: "Dashboard", url: "/", icon: LayoutDashboard },
  { title: "New Scan", url: "/scan", icon: Radar },
  { title: "Vulnerability Findings", url: "/findings", icon: Bug },
  { title: "Risk Analysis", url: "/risk", icon: Gauge },
  { title: "Scan History", url: "/history", icon: History },
  { title: "Security Reports", url: "/reports", icon: FileText },
] as const;

export function AppSidebar() {
  const path = useRouterState({ select: (r) => r.location.pathname });
  const settings = useSettings();
  const zap = isZapConfigured(settings);
  const isActive = (u: string) => (u === "/" ? path === "/" : path.startsWith(u));

  return (
    <Sidebar collapsible="icon">
      <SidebarHeader className="border-b border-sidebar-border">
        <Link to="/" className="flex items-center gap-2.5 px-1 py-1.5">
          <div className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-gradient-primary shadow-glow">
            <ShieldCheck className="size-5 text-primary-foreground" />
          </div>
          <div className="min-w-0 group-data-[collapsible=icon]:hidden">
            <div className="font-display text-base font-bold leading-tight">
              SecureScan <span className="text-primary">AI</span>
            </div>
            <div className="text-[11px] text-muted-foreground">Vulnerability Scanner</div>
          </div>
        </Link>
      </SidebarHeader>
      <SidebarContent>
        <SidebarGroup>
          <SidebarGroupLabel>Security</SidebarGroupLabel>
          <SidebarGroupContent>
            <SidebarMenu>
              {main.map((item) => (
                <SidebarMenuItem key={item.url}>
                  <SidebarMenuButton asChild isActive={isActive(item.url)} tooltip={item.title}>
                    <Link to={item.url}>
                      <item.icon />
                      <span>{item.title}</span>
                    </Link>
                  </SidebarMenuButton>
                </SidebarMenuItem>
              ))}
            </SidebarMenu>
          </SidebarGroupContent>
        </SidebarGroup>
        <SidebarGroup>
          <SidebarGroupLabel>System</SidebarGroupLabel>
          <SidebarGroupContent>
            <SidebarMenu>
              <SidebarMenuItem>
                <SidebarMenuButton asChild isActive={isActive("/settings")} tooltip="Settings">
                  <Link to="/settings">
                    <Settings />
                    <span>Settings</span>
                  </Link>
                </SidebarMenuButton>
              </SidebarMenuItem>
            </SidebarMenu>
          </SidebarGroupContent>
        </SidebarGroup>
      </SidebarContent>
      <SidebarFooter className="border-t border-sidebar-border group-data-[collapsible=icon]:hidden">
        <div className="rounded-lg border border-sidebar-border bg-sidebar-accent/50 p-3 text-xs">
          <div className="flex items-center gap-2 font-medium">
            <span className={`size-2 rounded-full ${zap ? "bg-success" : "bg-warning"}`} />
            {zap ? "OWASP ZAP configured" : "Demo + Flask backend"}
          </div>
          <p className="mt-1 text-muted-foreground">
            {zap ? "Real scans available." : "Real ZAP scans run through your Flask backend."}
          </p>
        </div>
      </SidebarFooter>
    </Sidebar>
  );
}
