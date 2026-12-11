import { z } from 'zod';

export const Ikev2ClientSchema = z.object({
  id: z.string().min(1),
  password: z.string().min(1),
  email: z.string().min(1),
  enable: z.boolean().default(true),
});
export type Ikev2Client = z.infer<typeof Ikev2ClientSchema>;

export const Ikev2InboundSettingsSchema = z.object({
  authMode: z.string().default('eap-mschapv2'),
  psk: z.string().default(''),
  serverAddr: z.string().default(''),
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
  clients: z.array(Ikev2ClientSchema).default([]),
});
export type Ikev2InboundSettings = z.infer<typeof Ikev2InboundSettingsSchema>;
