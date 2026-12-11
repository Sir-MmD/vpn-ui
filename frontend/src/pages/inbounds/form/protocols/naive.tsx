import { useTranslation } from 'react-i18next';
import { Button, Card, Form, Input, Select, Space, Switch } from 'antd';
import { MinusOutlined, PlusOutlined } from '@ant-design/icons';
import { useFieldArray, useFormContext, useWatch } from 'react-hook-form';

import { RandomUtil } from '@/utils';
import { FormField } from '@/components/form/rhf';

function NaiveClients() {
  const { t } = useTranslation();
  const { control } = useFormContext();
  const { fields, append, remove } = useFieldArray({ control, name: 'settings.clients' });
  return (
    <>
      <Form.Item label={t('pages.inbounds.openvpn.clients')}>
        <Button
          type="dashed"
          icon={<PlusOutlined aria-hidden />}
          onClick={() =>
            append({
              email: '',
              password: RandomUtil.randomLowerAndNum(16),
              naiveUsername: '',
              enable: true,
            })
          }
        >
          {t('pages.inbounds.openvpn.addClient')}
        </Button>
      </Form.Item>
      {fields.map((field, index) => (
        <Card
          key={field.id}
          size="small"
          style={{ marginBottom: 12 }}
          extra={
            <Button
              danger
              size="small"
              icon={<MinusOutlined aria-hidden />}
              onClick={() => remove(index)}
            >
              {t('remove')}
            </Button>
          }
        >
          <Space size="large" wrap>
            <FormField
              name={['settings', 'clients', index, 'email']}
              label={t('pages.inbounds.openvpn.accountEmail')}
            >
              <Input placeholder="client@example.com" />
            </FormField>
            <FormField
              name={['settings', 'clients', index, 'naiveUsername']}
              label={t('pages.inbounds.naive.username')}
            >
              <Input placeholder="defaults to account email" />
            </FormField>
            <FormField name={['settings', 'clients', index, 'password']} label={t('password')}>
              <Input.Password autoComplete="new-password" />
            </FormField>
            <FormField
              name={['settings', 'clients', index, 'enable']}
              label={t('enabled')}
              valueProp="checked"
            >
              <Switch />
            </FormField>
          </Space>
        </Card>
      ))}
    </>
  );
}

export default function NaiveFields() {
  const { t } = useTranslation();
  const { control, setValue } = useFormContext();
  const masqueradeType = (useWatch({ control, name: 'settings.masquerade.type' }) ??
    '404') as string;
  return (
    <>
      <Space size="large" wrap>
        <FormField name={['settings', 'network']} label={t('pages.inbounds.naive.network')}>
          <Select
            style={{ width: 190 }}
            options={[
              { value: 'tcp', label: 'TCP (HTTP/2)' },
              { value: 'udp', label: 'UDP (HTTP/3)' },
              { value: 'tcp,udp', label: 'TCP+UDP' },
            ]}
          />
        </FormField>
        <FormField
          name={['settings', 'masquerade', 'type']}
          label={t('pages.inbounds.naive.masquerade')}
        >
          <Select
            style={{ width: 190 }}
            onChange={(v) => setValue('settings.masquerade.type', v)}
            options={[
              { value: '404', label: t('pages.inbounds.naive.masq404') },
              { value: 'file', label: t('pages.inbounds.naive.masqFile') },
              { value: 'proxy', label: t('pages.inbounds.naive.masqProxy') },
              { value: 'string', label: t('pages.inbounds.naive.masqString') },
            ]}
          />
        </FormField>
      </Space>
      {masqueradeType === 'file' && (
        <FormField
          name={['settings', 'masquerade', 'file']}
          label={t('pages.inbounds.naive.directory')}
        >
          <Input placeholder="/var/www/html" />
        </FormField>
      )}
      {masqueradeType === 'proxy' && (
        <FormField
          name={['settings', 'masquerade', 'url']}
          label={t('pages.inbounds.naive.upstream')}
        >
          <Input placeholder="https://example.com" />
        </FormField>
      )}
      {masqueradeType === 'string' && (
        <FormField
          name={['settings', 'masquerade', 'string']}
          label={t('pages.inbounds.naive.body')}
        >
          <Input.TextArea rows={4} />
        </FormField>
      )}
      <NaiveClients />
    </>
  );
}
