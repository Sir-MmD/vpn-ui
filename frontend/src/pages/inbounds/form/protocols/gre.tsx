import { useTranslation } from 'react-i18next';
import { Button, Card, Form, Input, InputNumber, Select, Space, Switch, Typography } from 'antd';
import { MinusOutlined, PlusOutlined } from '@ant-design/icons';
import { useFieldArray, useFormContext } from 'react-hook-form';

import { selectTagRender } from '@/components/form';
import { FormField } from '@/components/form/rhf';

function GrePeers({ clientIndex, clientEmail }: { clientIndex: number; clientEmail: string }) {
  const { t } = useTranslation();
  const { control } = useFormContext();
  const { fields, append, remove } = useFieldArray({
    control,
    name: `settings.clients.${clientIndex}.peers` as const,
  });
  return (
    <>
      <Space style={{ marginBottom: 8 }}>
        <Typography.Text type="secondary">
          {t('pages.inbounds.gre.peers')} — {clientEmail || `#${clientIndex + 1}`}
        </Typography.Text>
        <Button
          size="small"
          onClick={() => append({ peerIp: '', remark: '' })}
          icon={<PlusOutlined aria-hidden />}
        >
          {t('pages.inbounds.gre.addPeer')}
        </Button>
      </Space>
      {fields.map((field, peerIndex) => (
        <Space.Compact key={field.id} block style={{ marginBottom: 8 }}>
          <FormField
            name={['settings', 'clients', clientIndex, 'peers', peerIndex, 'peerIp']}
            noStyle
          >
            <Input aria-label={t('pages.inbounds.gre.peerIp')} placeholder="203.0.113.10" />
          </FormField>
          <FormField
            name={['settings', 'clients', clientIndex, 'peers', peerIndex, 'remark']}
            noStyle
          >
            <Input
              aria-label={t('pages.inbounds.gre.peerRemark')}
              placeholder={t('pages.inbounds.gre.peerRemark')}
            />
          </FormField>
          <Button aria-label={t('remove')} onClick={() => remove(peerIndex)}>
            <MinusOutlined aria-hidden />
          </Button>
        </Space.Compact>
      ))}
    </>
  );
}

function GreClientCard({ index, onRemove }: { index: number; onRemove: () => void }) {
  const { t } = useTranslation();
  const { watch } = useFormContext();
  const email = (watch(`settings.clients.${index}.email`) ?? '') as string;
  return (
    <Card
      size="small"
      style={{ marginBottom: 12 }}
      title={email || `${t('pages.inbounds.gre.client')} #${index + 1}`}
      extra={
        <Button danger size="small" icon={<MinusOutlined aria-hidden />} onClick={onRemove}>
          {t('remove')}
        </Button>
      }
    >
      <Space size="large" wrap style={{ marginBottom: 8 }}>
        <FormField
          name={['settings', 'clients', index, 'email']}
          label={t('pages.inbounds.gre.accountEmail')}
        >
          <Input placeholder="site-a@example.com" />
        </FormField>
        <FormField
          name={['settings', 'clients', index, 'enable']}
          label={t('enabled')}
          valueProp="checked"
        >
          <Switch />
        </FormField>
      </Space>
      <GrePeers clientIndex={index} clientEmail={email} />
    </Card>
  );
}

export default function GreFields() {
  const { t } = useTranslation();
  const { control } = useFormContext();
  const { fields, append, remove } = useFieldArray({ control, name: 'settings.clients' });

  return (
    <>
      <FormField
        name={['settings', 'ipRanges']}
        label={t('pages.inbounds.gre.ipRanges')}
        tooltip={t('pages.inbounds.gre.ipRangesHint')}
      >
        <Select
          mode="tags"
          tokenSeparators={[',', ' ']}
          tagRender={selectTagRender}
          placeholder="10.9.3.2-10.9.3.254"
        />
      </FormField>
      <Space size="large" wrap>
        <FormField
          name={['settings', 'userLimit']}
          label={t('pages.inbounds.gre.userLimit')}
          tooltip={t('pages.inbounds.gre.userLimitHint')}
        >
          <InputNumber min={0} max={64} style={{ width: 120 }} placeholder="1" />
        </FormField>
        <FormField name={['settings', 'mtu']} label={t('pages.inbounds.gre.mtu')}>
          <InputNumber min={0} max={9000} style={{ width: 120 }} placeholder="auto" />
        </FormField>
        <FormField name={['settings', 'ttl']} label={t('pages.inbounds.gre.ttl')}>
          <InputNumber min={0} max={255} style={{ width: 120 }} />
        </FormField>
      </Space>
      <Space size="large" wrap>
        <FormField
          name={['settings', 'allowRaw']}
          label={t('pages.inbounds.gre.allowRaw')}
          valueProp="checked"
        >
          <Switch />
        </FormField>
        <FormField
          name={['settings', 'ipsecEnable']}
          label={t('pages.inbounds.gre.ipsecEnable')}
          valueProp="checked"
        >
          <Switch />
        </FormField>
        <FormField
          name={['settings', 'fouEnable']}
          label={t('pages.inbounds.gre.fouEnable')}
          valueProp="checked"
        >
          <Switch />
        </FormField>
      </Space>
      <Space size="large" wrap>
        <FormField name={['settings', 'ipsecPsk']} label={t('pages.inbounds.gre.ipsecPsk')}>
          <Input.Password autoComplete="new-password" />
        </FormField>
        <FormField name={['settings', 'fouPort']} label={t('pages.inbounds.gre.fouPort')}>
          <InputNumber min={1} max={65535} style={{ width: 140 }} />
        </FormField>
      </Space>
      <Space size="large" wrap>
        <FormField
          name={['settings', 'clientToClient']}
          label={t('pages.inbounds.gre.clientToClient')}
          valueProp="checked"
        >
          <Switch />
        </FormField>
        <FormField
          name={['settings', 'crossInbound']}
          label={t('pages.inbounds.gre.crossInbound')}
          valueProp="checked"
        >
          <Switch />
        </FormField>
      </Space>
      <FormField
        name={['settings', 'userLimitStrategy']}
        label={t('pages.inbounds.gre.userLimitStrategy')}
      >
        <Select
          options={[
            { value: 'accept', label: 'accept' },
            { value: 'reject', label: 'reject' },
          ]}
        />
      </FormField>
      <Form.Item label={t('pages.inbounds.gre.clients')}>
        <Button
          type="dashed"
          onClick={() =>
            append({
              email: '',
              enable: true,
              peers: [{ peerIp: '', remark: '' }],
            })
          }
          icon={<PlusOutlined aria-hidden />}
        >
          {t('pages.inbounds.gre.addClient')}
        </Button>
      </Form.Item>
      {fields.map((field, index) => (
        <GreClientCard key={field.id} index={index} onRemove={() => remove(index)} />
      ))}
    </>
  );
}
