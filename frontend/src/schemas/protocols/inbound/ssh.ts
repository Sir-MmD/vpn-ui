import { z } from 'zod';

export const SshClientSchema = z.object({
  id: z.string().min(1),
  password: z.string().min(1),
  email: z.string().min(1),
  enable: z.boolean().default(true),
  userLimitOverride: z.number().int().min(1).max(64).nullable().optional(),
});
export type SshClient = z.infer<typeof SshClientSchema>;

export const SshExternalProxySchema = z.object({
  dest: z.string().default(''),
  port: z.number().int().min(0).max(65535).default(0),
  remark: z.string().default(''),
});
export type SshExternalProxy = z.infer<typeof SshExternalProxySchema>;

export const SshInboundSettingsSchema = z.object({
  userLimit: z.number().int().min(0).max(64).nullable().optional(),
  userLimitStrategy: z.string().default('accept'),
  externalProxy: z.array(SshExternalProxySchema).default([]),
  clients: z.array(SshClientSchema).default([]),
});
export type SshInboundSettings = z.infer<typeof SshInboundSettingsSchema>;
