import { z } from 'zod';

export const NaiveClientSchema = z.object({
  email: z.string().min(1),
  password: z.string().min(1),
  naiveUsername: z.string().default(''),
  enable: z.boolean().default(true),
});
export type NaiveClient = z.infer<typeof NaiveClientSchema>;

export const NaiveMasqueradeSchema = z.object({
  type: z.string().default('404'),
  file: z.string().default(''),
  url: z.string().default(''),
  string: z.string().default(''),
});
export type NaiveMasquerade = z.infer<typeof NaiveMasqueradeSchema>;

export const NaiveInboundSettingsSchema = z.object({
  network: z.string().default('tcp'),
  masquerade: NaiveMasqueradeSchema.default({
    type: '404',
    file: '',
    url: '',
    string: '',
  }),
  clients: z.array(NaiveClientSchema).default([]),
});
export type NaiveInboundSettings = z.infer<typeof NaiveInboundSettingsSchema>;
