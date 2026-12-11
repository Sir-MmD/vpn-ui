import { z } from 'zod';

export const AnyTlsClientSchema = z.object({
  email: z.string().min(1),
  password: z.string().min(1),
  enable: z.boolean().default(true),
});
export type AnyTlsClient = z.infer<typeof AnyTlsClientSchema>;

export const AnyTlsInboundSettingsSchema = z.object({
  paddingScheme: z.array(z.string()).default([]),
  clients: z.array(AnyTlsClientSchema).default([]),
});
export type AnyTlsInboundSettings = z.infer<typeof AnyTlsInboundSettingsSchema>;
