import { z } from 'zod';

export const OpenVpnExternalProxySchema = z.object({
  dest: z.string().default(''),
  port: z.number().int().min(0).max(65535).default(0),
  remark: z.string().default(''),
});
export type OpenVpnExternalProxy = z.infer<typeof OpenVpnExternalProxySchema>;

export const OpenVpnClientSchema = z.object({
  id: z.string().min(1),
  password: z.string().min(1),
  email: z.string().min(1),
  enable: z.boolean().default(true),
  slot: z.number().int().nonnegative().nullable().optional(),
  userLimitOverride: z.number().int().min(1).max(64).nullable().optional(),
});
export type OpenVpnClient = z.infer<typeof OpenVpnClientSchema>;

export const OpenVpnInboundSettingsSchema = z.object({
  udpEnable: z.boolean().default(true),
  tcpEnable: z.boolean().default(false),
  tcpPort: z.number().int().min(0).max(65535).default(0),
  separatePorts: z.boolean().nullable().optional(),
  dns1: z.string().default('8.8.8.8'),
  dns2: z.string().default('8.8.4.4'),
  mtu: z.number().int().min(0).max(9000).default(0),
  caCert: z.string().default(''),
  caKey: z.string().default(''),
  serverCert: z.string().default(''),
  serverKey: z.string().default(''),
  tlsCrypt: z.string().default(''),
  tlsUseFile: z.boolean().default(false),
  caCertFile: z.string().default(''),
  serverCertFile: z.string().default(''),
  serverKeyFile: z.string().default(''),
  tlsCryptFile: z.string().default(''),
  tlsCryptEnable: z.boolean().default(true),
  friendlyName: z.string().default(''),
  cipherMode: z.string().default('new'),
  ciphers: z.array(z.string()).default(['AES-256-GCM', 'AES-128-GCM', 'CHACHA20-POLY1305']),
  externalProxy: z.array(OpenVpnExternalProxySchema).default([]),
  clientToClient: z.boolean().default(false),
  crossInbound: z.boolean().default(false),
  userLimit: z.number().int().min(0).max(64).nullable().optional(),
  userLimitStrategy: z.string().default('accept'),
  ipRanges: z.array(z.string()).default([]),
  clients: z.array(OpenVpnClientSchema).default([]),
});
export type OpenVpnInboundSettings = z.infer<typeof OpenVpnInboundSettingsSchema>;
