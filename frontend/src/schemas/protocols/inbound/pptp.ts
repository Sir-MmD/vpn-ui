import { z } from 'zod';

export const PptpClientSchema = z.object({
  id: z.string().min(1),
  password: z.string().min(1),
  email: z.string().min(1),
  enable: z.boolean().default(true),
});
export type PptpClient = z.infer<typeof PptpClientSchema>;

export const PptpInboundSettingsSchema = z.object({
  dns1: z.string().default('8.8.8.8'),
  dns2: z.string().default('8.8.4.4'),
  mtu: z.number().int().min(0).max(1500).default(0),
  clientToClient: z.boolean().default(false),
  crossInbound: z.boolean().default(false),
  userLimit: z.number().int().min(0).max(64).nullable().optional(),
  userLimitStrategy: z.string().default('accept'),
  ipRanges: z.array(z.string()).default([]),
  clients: z.array(PptpClientSchema).default([]),
});
export type PptpInboundSettings = z.infer<typeof PptpInboundSettingsSchema>;
