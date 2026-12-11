import { useTranslation } from 'react-i18next';
import { Button, Card, Form, Input, InputNumber, Select, Space, Switch } from 'antd';
import { MinusOutlined, PlusOutlined } from '@ant-design/icons';
import { useFieldArray, useFormContext } from 'react-hook-form';

import { RandomUtil } from '@/utils';
import { FormField } from '@/components/form/rhf';

function SshClients() {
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
              id: RandomUtil.randomLowerAndNum(8),
              password: RandomUtil.randomLowerAndNum(12),
              email: '',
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
              name={['settings', 'clients', index, 'id']}
              label={t('pages.inbounds.openvpn.username')}
            >
              <Input autoComplete="off" />
            </FormField>
            <FormField name={['settings', 'clients', index, 'password']} label={t('password')}>
              <Input.Password autoComplete="new-password" />
            </FormField>
            <FormField
              name={['settings', 'clients', index, 'email']}
              label={t('pages.inbounds.openvpn.accountEmail')}
            >
              <Input placeholder="client@example.com" />
            </FormField>
            <FormField
              name={['settings', 'clients', index, 'userLimitOverride']}
              label={t('pages.inbounds.ssh.userLimitOverride')}
            >
              <InputNumber min={1} max={64} style={{ width: 120 }} placeholder="inherit" />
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

function SshExternalProxies() {
  const { t } = useTranslation();
  const { control } = useFormContext();
  const { fields, append, remove } = useFieldArray({ control, name: 'settings.externalProxy' });
  return (
    <>
      <Form.Item label={t('pages.inbounds.ssh.externalProxy')}>
        <Button
          type="dashed"
          icon={<PlusOutlined aria-hidden />}
          onClick={() => append({ dest: '', port: 22, remark: '' })}
        >
          {t('pages.inbounds.ssh.addProxy')}
        </Button>
      </Form.Item>
      {fields.map((field, index) => (
        <Space key={field.id} size="small" wrap style={{ marginBottom: 8 }}>
          <FormField name={['settings', 'externalProxy', index, 'dest']} label={t('host')}>
            <Input placeholder="relay.example.com" />
          </FormField>
          <FormField
            name={['settings', 'externalProxy', index, 'port']}
            label={t('pages.inbounds.port')}
          >
            <InputNumber min={0} max={65535} style={{ width: 110 }} placeholder="22" />
          </FormField>
          <FormField name={['settings', 'externalProxy', index, 'remark']} label={t('remark')}>
            <Input placeholder="relay" />
          </FormField>
          <Button danger icon={<MinusOutlined aria-hidden />} onClick={() => remove(index)}>
            {t('remove')}
          </Button>
        </Space>
      ))}
    </>
  );
}

export default function SshFields() {
  const { t } = useTranslation();
  return (
    <>
      <Space size="large" wrap>
        <FormField name={['settings', 'userLimit']} label={t('pages.inbounds.gre.userLimit')}>
          <InputNumber min={0} max={64} style={{ width: 120 }} placeholder="1" />
        </FormField>
        <FormField
          name={['settings', 'userLimitStrategy']}
          label={t('pages.inbounds.gre.userLimitStrategy')}
        >
          <Select options={[{ value: 'accept' }, { value: 'reject' }]} />
        </FormField>
      </Space>
      <SshExternalProxies />
      <SshClients />
    </>
  );
}
