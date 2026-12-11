import { useTranslation } from 'react-i18next';
import { Button, Card, Form, Input, Space, Switch } from 'antd';
import { MinusOutlined, PlusOutlined } from '@ant-design/icons';
import { useFieldArray, useFormContext, useWatch } from 'react-hook-form';

import { RandomUtil } from '@/utils';
import { FormField } from '@/components/form/rhf';

function AnyTlsClients() {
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

export default function AnyTlsFields() {
  const { t } = useTranslation();
  const { control, setValue } = useFormContext();
  const padding = (useWatch({ control, name: 'settings.paddingScheme' }) ?? []) as string[];
  return (
    <>
      <Form.Item htmlFor="anytls-padding" label={t('pages.inbounds.anytls.paddingScheme')}>
        <Input.TextArea
          id="anytls-padding"
          rows={5}
          value={padding.join('\n')}
          onChange={(e) => setValue('settings.paddingScheme', e.target.value.split('\n'))}
          placeholder={'stop=8\n0=30-30\n1=100-400'}
        />
      </Form.Item>
      <AnyTlsClients />
    </>
  );
}
