import { z } from 'zod';

export const SstpClientSchema = z.object({
  id: z.string().min(1),
  password: z.string().min(1),
  email: z.string().min(1),
  enable: z.boolean().default(true),
});
export type SstpClient = z.infer<typeof SstpClientSchema>;

export const SstpInboundSettingsSchema = z.object({
  dns1: z.string().default('8.8.8.8'),
  dns2: z.string().default('8.8.4.4'),
  mtu: z.number().int().min(0).max(1500).default(0),
  tlsUseFile: z.boolean().default(false),
  certificateFile: z.string().default(''),
  keyFile: z.string().default(''),
  certificate: z.string().default(''),
  key: z.string().default(''),
  caCert: z.string().default(''),
  clientToClient: z.boolean().default(false),
  crossInbound: z.boolean().default(false),
  userLimit: z.number().int().min(0).max(64).nullable().optional(),
  userLimitStrategy: z.string().default('accept'),
  ipRanges: z.array(z.string()).default([]),
  clients: z.array(SstpClientSchema).default([]),
});
export type SstpInboundSettings = z.infer<typeof SstpInboundSettingsSchema>;
