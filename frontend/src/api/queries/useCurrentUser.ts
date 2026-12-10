import { useQuery } from '@tanstack/react-query';

import { HttpUtil } from '@/utils';
import { parseMsg } from '@/utils/zodValidate';
import { keys } from '@/api/queryKeys';
import { CurrentUserSchema } from '@/schemas/management';
import type { z } from 'zod';

export type CurrentUser = z.infer<typeof CurrentUserSchema>;

async function fetchCurrentUser(): Promise<CurrentUser> {
  const msg = await HttpUtil.get('/panel/api/admins/current', undefined, { silent: true });
  if (!msg?.success) throw new Error(msg?.msg || 'Failed to load the current user');
  const validated = parseMsg(msg, CurrentUserSchema, 'admins/current');
  if (!validated.obj) throw new Error('Empty current-user response');
  return validated.obj;
}

export function useCurrentUser() {
  return useQuery({
    queryKey: keys.management.current(),
    queryFn: fetchCurrentUser,
    staleTime: 5 * 60_000,
    retry: false,
  });
}
