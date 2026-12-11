import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  Alert,
  Button,
  Card,
  Form,
  Input,
  InputNumber,
  Select,
  Space,
  Switch,
  Typography,
  message,
} from 'antd';
import { MinusOutlined, PlusOutlined, SafetyCertificateOutlined } from '@ant-design/icons';
import { useFieldArray, useFormContext, useWatch } from 'react-hook-form';

import { HttpUtil, RandomUtil } from '@/utils';
import { selectTagRender } from '@/components/form';
import { FormField } from '@/components/form/rhf';

const DEFAULT_CIPHERS = ['AES-256-GCM', 'AES-128-GCM', 'CHACHA20-POLY1305'];

function OpenVpnClients() {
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

export default function OpenVpnFields() {
  const { t } = useTranslation();
  const [messageApi, contextHolder] = message.useMessage();
  const { control, setValue } = useFormContext();
  const [generating, setGenerating] = useState(false);
  const caCert = (useWatch({ control, name: 'settings.caCert' }) ?? '') as string;
  const tlsCrypt = (useWatch({ control, name: 'settings.tlsCrypt' }) ?? '') as string;
  const tlsCryptEnable = (useWatch({ control, name: 'settings.tlsCryptEnable' }) ??
    true) as boolean;

  async function generateCerts() {
    setGenerating(true);
    try {
      const msg = await HttpUtil.post('/panel/api/protocols/openvpn/certificates', undefined, {
        silent: true,
      });
      if (!msg?.success) {
        messageApi.error(msg?.msg || t('somethingWentWrong'));
        return;
      }
      const obj = msg.obj as {
        caCert: string;
        caKey: string;
        serverCert: string;
        serverKey: string;
        tlsCrypt: string;
      };
      setValue('settings.caCert', obj.caCert);
      setValue('settings.caKey', obj.caKey);
      setValue('settings.serverCert', obj.serverCert);
      setValue('settings.serverKey', obj.serverKey);
      setValue('settings.tlsCrypt', obj.tlsCrypt);
      setValue('settings.tlsCryptEnable', true);
      messageApi.success(t('pages.inbounds.openvpn.certsGenerated'));
    } catch {
      messageApi.error(t('somethingWentWrong'));
    } finally {
      setGenerating(false);
    }
  }

  return (
    <>
      {contextHolder}
      <Alert
        type={caCert ? 'success' : 'warning'}
        showIcon
        style={{ marginBottom: 12 }}
        message={
          caCert ? t('pages.inbounds.openvpn.certsReady') : t('pages.inbounds.openvpn.certsMissing')
        }
        action={
          <Button
            size="small"
            loading={generating}
            icon={<SafetyCertificateOutlined aria-hidden />}
            onClick={generateCerts}
          >
            {t('pages.inbounds.openvpn.generateCerts')}
          </Button>
        }
      />
      <Space size="large" wrap>
        <FormField name={['settings', 'udpEnable']} label="UDP" valueProp="checked">
          <Switch />
        </FormField>
        <FormField name={['settings', 'tcpEnable']} label="TCP" valueProp="checked">
          <Switch />
        </FormField>
        <FormField name={['settings', 'tcpPort']} label={t('pages.inbounds.openvpn.tcpPort')}>
          <InputNumber min={0} max={65535} style={{ width: 140 }} placeholder="0" />
        </FormField>
        <FormField
          name={['settings', 'separatePorts']}
          label={t('pages.inbounds.openvpn.separatePorts')}
          valueProp="checked"
        >
          <Switch />
        </FormField>
      </Space>
      <Space size="large" wrap>
        <FormField name={['settings', 'dns1']} label={t('pages.inbounds.openvpn.dns1')}>
          <Input />
        </FormField>
        <FormField name={['settings', 'dns2']} label={t('pages.inbounds.openvpn.dns2')}>
          <Input />
        </FormField>
        <FormField name={['settings', 'mtu']} label={t('pages.inbounds.gre.mtu')}>
          <InputNumber min={0} max={9000} style={{ width: 120 }} placeholder="auto" />
        </FormField>
      </Space>
      <Space size="large" wrap>
        <FormField
          name={['settings', 'friendlyName']}
          label={t('pages.inbounds.openvpn.friendlyName')}
        >
          <Input />
        </FormField>
        <FormField name={['settings', 'tlsCryptEnable']} label="TLS-Crypt" valueProp="checked">
          <Switch />
        </FormField>
        <FormField
          name={['settings', 'clientToClient']}
          label={t('pages.inbounds.gre.clientToClient')}
          valueProp="checked"
        >
          <Switch />
        </FormField>
      </Space>
      {tlsCryptEnable && !tlsCrypt && (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 12 }}
          message={t('pages.inbounds.openvpn.tlsCryptMissing')}
        />
      )}
      <FormField name={['settings', 'ciphers']} label={t('pages.inbounds.openvpn.ciphers')}>
        <Select
          mode="tags"
          tagRender={selectTagRender}
          options={DEFAULT_CIPHERS.map((value) => ({ value, label: value }))}
        />
      </FormField>
      <FormField name={['settings', 'ipRanges']} label={t('pages.inbounds.gre.ipRanges')}>
        <Select
          mode="tags"
          tokenSeparators={[',', ' ']}
          tagRender={selectTagRender}
          placeholder="10.2.1.2-10.2.1.254"
        />
      </FormField>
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
      <Typography.Paragraph type="secondary">
        {t('pages.inbounds.openvpn.cipherHint')}
      </Typography.Paragraph>
      <OpenVpnClients />
    </>
  );
}
