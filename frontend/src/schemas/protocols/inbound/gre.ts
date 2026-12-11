import { z } from 'zod';

export const GrePeerSchema = z.object({
  peerIp: z.string().default(''),
  remark: z.string().default(''),
});
export type GrePeer = z.infer<typeof GrePeerSchema>;

export const GreClientSchema = z.object({
  email: z.string().min(1),
  enable: z.boolean().default(true),
  peers: z.array(GrePeerSchema).default([]),
  slot: z.number().int().nonnegative().nullable().optional(),
});
export type GreClient = z.infer<typeof GreClientSchema>;

// GRE settings mirror vpn-ui's greSettings JSON tags. The panel's generic
// Xray-client projection is skipped for this protocol, so peers survive.
export const GreInboundSettingsSchema = z.object({
  ipsecEnable: z.boolean().default(false),
  ipsecPsk: z.string().default(''),
  allowRaw: z.boolean().default(true),
  fouEnable: z.boolean().default(false),
  fouPort: z.number().int().min(1).max(65535).default(15547),
  mtu: z.number().int().min(0).max(9000).default(0),
  ttl: z.number().int().min(0).max(255).default(64),
  clientToClient: z.boolean().default(false),
  crossInbound: z.boolean().default(false),
  userLimit: z.number().int().min(0).max(64).nullable().optional(),
  userLimitStrategy: z.string().default('accept'),
  ipRanges: z.array(z.string()).default([]),
  clients: z.array(GreClientSchema).default([]),
});
export type GreInboundSettings = z.infer<typeof GreInboundSettingsSchema>;
