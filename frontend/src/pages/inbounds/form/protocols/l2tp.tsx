import { useTranslation } from 'react-i18next';
import { Button, Card, Form, Input, InputNumber, Select, Space, Switch } from 'antd';
import { MinusOutlined, PlusOutlined } from '@ant-design/icons';
import { useFieldArray, useFormContext, useWatch } from 'react-hook-form';

import { RandomUtil } from '@/utils';
import { selectTagRender } from '@/components/form';
import { FormField } from '@/components/form/rhf';

function L2tpClients() {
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

export default function L2tpFields() {
  const { t } = useTranslation();
  const { control } = useFormContext();
  const ipsecEnable = (useWatch({ control, name: 'settings.ipsecEnable' }) ?? true) as boolean;

  return (
    <>
      <Space size="large" wrap>
        <FormField
          name={['settings', 'ipsecEnable']}
          label={t('pages.inbounds.l2tp.ipsecEnable')}
          valueProp="checked"
        >
          <Switch />
        </FormField>
        {ipsecEnable && (
          <FormField name={['settings', 'ipsecPsk']} label={t('pages.inbounds.l2tp.ipsecPsk')}>
            <Input.Password autoComplete="new-password" placeholder="pre-shared key" />
          </FormField>
        )}
        {ipsecEnable && (
          <FormField
            name={['settings', 'allowRaw']}
            label={t('pages.inbounds.l2tp.allowRaw')}
            valueProp="checked"
          >
            <Switch />
          </FormField>
        )}
      </Space>
      <Space size="large" wrap>
        <FormField name={['settings', 'dns1']} label={t('pages.inbounds.openvpn.dns1')}>
          <Input />
        </FormField>
        <FormField name={['settings', 'dns2']} label={t('pages.inbounds.openvpn.dns2')}>
          <Input />
        </FormField>
        <FormField name={['settings', 'mtu']} label={t('pages.inbounds.gre.mtu')}>
          <InputNumber min={0} max={1500} style={{ width: 120 }} placeholder="1400" />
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
      <FormField name={['settings', 'ipRanges']} label={t('pages.inbounds.gre.ipRanges')}>
        <Select
          mode="tags"
          tokenSeparators={[',', ' ']}
          tagRender={selectTagRender}
          placeholder="10.0.1.2-10.0.1.254"
        />
      </FormField>
      <L2tpClients />
    </>
  );
}
