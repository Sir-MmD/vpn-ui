import { z } from 'zod';

export const CurrentUserSchema = z
  .object({
    id: z.number(),
    username: z.string(),
    nickname: z.string().optional(),
    isSuperAdmin: z.boolean(),
    isReseller: z.boolean(),
    enable: z.boolean(),
    twoFactorEnable: z.boolean().optional(),
    permissions: z.array(z.string()).optional(),
  })
  .loose();

export const AdminViewSchema = z
  .object({
    id: z.number(),
    username: z.string(),
    nickname: z.string().optional(),
    isSuperAdmin: z.boolean(),
    enable: z.boolean(),
    twoFactorEnable: z.boolean().optional(),
    permissions: z.array(z.string()).optional(),
    inboundCount: z.number().optional(),
    inboundIds: z.array(z.number()).optional(),
  })
  .loose();

export const AdminListSchema = z.array(AdminViewSchema);

export const ResellerViewSchema = z
  .object({
    id: z.number(),
    userId: z.number(),
    username: z.string(),
    nickname: z.string().optional(),
    enable: z.boolean(),
    allowanceBytes: z.number(),
    spentBytes: z.number(),
    availableBytes: z.number(),
    unlimited: z.boolean(),
    daysPerGb: z.number().optional(),
    minCreateGb: z.number().optional(),
    minAddGb: z.number().optional(),
    allowExternalProxy: z.boolean().optional(),
    allowOverview: z.boolean().optional(),
    allowOverviewManage: z.boolean().optional(),
    createdBy: z.number().optional(),
    clientCount: z.number().optional(),
  })
  .loose();

export const ResellerListSchema = z.array(ResellerViewSchema);

export const ProtocolDefinitionSchema = z
  .object({
    protocol: z.string(),
    name: z.string(),
    description: z.string().optional(),
    defaultPort: z.number().optional(),
    inbound: z.boolean(),
    outbound: z.boolean(),
    backend: z.string().optional(),
    needsRoot: z.boolean().optional(),
    ready: z.boolean(),
  })
  .loose();

export const ProtocolListSchema = z.array(ProtocolDefinitionSchema);

export interface AdminView {
  id: number;
  username: string;
  nickname?: string;
  isSuperAdmin: boolean;
  enable: boolean;
  twoFactorEnable?: boolean;
  permissions?: string[];
  inboundCount?: number;
  inboundIds?: number[];
}

export interface ResellerView {
  id: number;
  userId: number;
  username: string;
  nickname?: string;
  enable: boolean;
  allowanceBytes: number;
  spentBytes: number;
  availableBytes: number;
  unlimited: boolean;
  daysPerGb?: number;
  minCreateGb?: number;
  minAddGb?: number;
  allowExternalProxy?: boolean;
  allowOverview?: boolean;
  allowOverviewManage?: boolean;
  createdBy?: number;
  clientCount?: number;
}

export interface ProtocolDefinition {
  protocol: string;
  name: string;
  description?: string;
  defaultPort?: number;
  inbound: boolean;
  outbound: boolean;
  backend?: string;
  needsRoot?: boolean;
  ready: boolean;
}

export const ADMIN_PERMISSIONS: { slug: string; labelKey: string }[] = [
  { slug: 'accessInbounds', labelKey: 'pages.management.permissions.accessInbounds' },
  { slug: 'createInbound', labelKey: 'pages.management.permissions.createInbound' },
  { slug: 'editInbound', labelKey: 'pages.management.permissions.editInbound' },
  { slug: 'deleteInbound', labelKey: 'pages.management.permissions.deleteInbound' },
  { slug: 'createClient', labelKey: 'pages.management.permissions.createClient' },
  { slug: 'editClient', labelKey: 'pages.management.permissions.editClient' },
  { slug: 'deleteClient', labelKey: 'pages.management.permissions.deleteClient' },
  { slug: 'bulkOperation', labelKey: 'pages.management.permissions.bulkOperation' },
  { slug: 'accessCoreSettings', labelKey: 'pages.management.permissions.accessCoreSettings' },
  { slug: 'accessXraySettings', labelKey: 'pages.management.permissions.accessXraySettings' },
  { slug: 'accessPanelSettings', labelKey: 'pages.management.permissions.accessPanelSettings' },
  { slug: 'manageResellers', labelKey: 'pages.management.permissions.manageResellers' },
  { slug: 'accessOverview', labelKey: 'pages.management.permissions.accessOverview' },
  { slug: 'manageOverview', labelKey: 'pages.management.permissions.manageOverview' },
];
