import { z } from 'zod';

export const L2tpClientSchema = z.object({
  id: z.string().min(1),
  password: z.string().min(1),
  email: z.string().min(1),
  enable: z.boolean().default(true),
});
export type L2tpClient = z.infer<typeof L2tpClientSchema>;

export const L2tpInboundSettingsSchema = z.object({
  ipsecEnable: z.boolean().default(true),
  ipsecPsk: z.string().default(''),
  allowRaw: z.boolean().default(false),
  dns1: z.string().default('8.8.8.8'),
  dns2: z.string().default('8.8.4.4'),
  mtu: z.number().int().min(0).max(1500).default(0),
  clientToClient: z.boolean().default(false),
  crossInbound: z.boolean().default(false),
  userLimit: z.number().int().min(0).max(64).nullable().optional(),
  userLimitStrategy: z.string().default('accept'),
  ipRanges: z.array(z.string()).default([]),
  clients: z.array(L2tpClientSchema).default([]),
});
export type L2tpInboundSettings = z.infer<typeof L2tpInboundSettingsSchema>;
