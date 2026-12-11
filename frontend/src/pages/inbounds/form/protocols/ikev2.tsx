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
  message,
} from 'antd';
import { MinusOutlined, PlusOutlined, SafetyCertificateOutlined } from '@ant-design/icons';
import { useFieldArray, useFormContext, useWatch } from 'react-hook-form';

import { HttpUtil, RandomUtil } from '@/utils';
import { selectTagRender } from '@/components/form';
import { FormField } from '@/components/form/rhf';

function Ikev2Clients() {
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

export default function Ikev2Fields() {
  const { t } = useTranslation();
  const [messageApi, contextHolder] = message.useMessage();
  const { control, setValue } = useFormContext();
  const [generating, setGenerating] = useState(false);
  const authMode = (useWatch({ control, name: 'settings.authMode' }) ?? 'eap-mschapv2') as string;
  const certificate = (useWatch({ control, name: 'settings.certificate' }) ?? '') as string;
  const tlsUseFile = (useWatch({ control, name: 'settings.tlsUseFile' }) ?? false) as boolean;

  async function generateCert() {
    setGenerating(true);
    try {
      const msg = await HttpUtil.post('/panel/api/protocols/ikev2/certificates', undefined, {
        silent: true,
      });
      if (!msg?.success) {
        messageApi.error(msg?.msg || t('somethingWentWrong'));
        return;
      }
      const obj = msg.obj as { certificate: string; key: string; caCert: string };
      setValue('settings.tlsUseFile', false);
      setValue('settings.certificate', obj.certificate);
      setValue('settings.key', obj.key);
      setValue('settings.caCert', obj.caCert);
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
      <Space size="large" wrap>
        <FormField name={['settings', 'authMode']} label={t('pages.inbounds.ikev2.authMode')}>
          <Select
            style={{ width: 190 }}
            options={[
              { value: 'eap-mschapv2', label: t('pages.inbounds.ikev2.eapMschapv2') },
              { value: 'eap-tls', label: t('pages.inbounds.ikev2.eapTls') },
              { value: 'psk', label: t('pages.inbounds.ikev2.pskMode') },
            ]}
          />
        </FormField>
        {authMode === 'psk' ? (
          <FormField name={['settings', 'psk']} label={t('pages.inbounds.ikev2.psk')}>
            <Input.Password autoComplete="new-password" placeholder="pre-shared key" />
          </FormField>
        ) : (
          <FormField name={['settings', 'serverAddr']} label={t('pages.inbounds.ikev2.serverAddr')}>
            <Input placeholder="vpn.example.com" />
          </FormField>
        )}
      </Space>
      {authMode !== 'psk' && (
        <>
          <Alert
            type={certificate || tlsUseFile ? 'success' : 'warning'}
            showIcon
            style={{ marginBottom: 12 }}
            message={
              certificate || tlsUseFile
                ? t('pages.inbounds.ikev2.certReady')
                : t('pages.inbounds.ikev2.certMissing')
            }
            action={
              <Button
                size="small"
                loading={generating}
                icon={<SafetyCertificateOutlined aria-hidden />}
                onClick={generateCert}
              >
                {t('pages.inbounds.openvpn.generateCerts')}
              </Button>
            }
          />
          <Space size="large" wrap style={{ marginBottom: 12 }}>
            <FormField
              name={['settings', 'tlsUseFile']}
              label={t('pages.inbounds.ikev2.useCertFiles')}
              valueProp="checked"
            >
              <Switch />
            </FormField>
            {tlsUseFile ? (
              <>
                <FormField
                  name={['settings', 'certificateFile']}
                  label={t('pages.inbounds.ikev2.certPath')}
                >
                  <Input placeholder="/path/to/fullchain.pem" />
                </FormField>
                <FormField name={['settings', 'keyFile']} label={t('pages.inbounds.ikev2.keyPath')}>
                  <Input placeholder="/path/to/privkey.pem" />
                </FormField>
              </>
            ) : (
              <FormField
                name={['settings', 'certificate']}
                label={t('pages.inbounds.ikev2.certificate')}
              >
                <Input placeholder="PEM content from Generate Self-Signed Cert" />
              </FormField>
            )}
          </Space>
        </>
      )}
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
          placeholder="10.6.1.2-10.6.1.254"
        />
      </FormField>
      <Ikev2Clients />
    </>
  );
}
