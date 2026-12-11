import { useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Descriptions,
  Form,
  Input,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
  message,
} from 'antd';
import { HttpUtil } from '@/utils';
import { selectTagRender } from '@/components/form';

type SSLCertInfo = {
  identifiers?: string[];
  notAfter?: string;
  issuer?: string;
  keyType?: string;
};

type SSLProfile = {
  name: string;
  certPath: string;
  keyPath: string;
  nickname: string;
  autoRenew: boolean;
  usedByPanel: boolean;
  usedBySub: boolean;
  active?: SSLCertInfo;
};

type SSLStatus = {
  profile: string;
  profiles: SSLProfile[];
  adoptable?: unknown[];
  legacyRenewal: boolean;
  storeRoot: string;
  acmeHome: string;
  certPath: string;
  keyPath: string;
  active?: SSLCertInfo;
  usedByPanel: boolean;
  usedBySub: boolean;
  running?: { op: string; identifiers: string[] };
};

type SSLStep = {
  Name?: string;
  name?: string;
  OK?: boolean;
  ok?: boolean;
  Msg?: string;
  msg?: string;
  Warn?: boolean;
  warn?: boolean;
};
type SSLRun = {
  running: boolean;
  done: boolean;
  op: string;
  failed: boolean;
  summary: string;
  steps: SSLStep[];
};

type IssueForm = {
  profile: string;
  identifiers: string[];
  challenge: string;
  email: string;
  staging: boolean;
  keyType: string;
  webrootPath: string;
  cloudflareToken: string;
};

const challengeOptions = [
  { value: 'standalone-domain', label: 'HTTP-01 (standalone, domain)' },
  { value: 'standalone-ip', label: 'HTTP-01 (standalone, IP)' },
  { value: 'webroot', label: 'HTTP-01 (existing webroot)' },
  { value: 'cloudflare-dns', label: 'DNS-01 (Cloudflare)' },
];

export default function SslTab() {
  const [messageApi, contextHolder] = message.useMessage();
  const [status, setStatus] = useState<SSLStatus | null>(null);
  const [run, setRun] = useState<SSLRun | null>(null);
  const [form] = Form.useForm<IssueForm>();
  const challenge = Form.useWatch('challenge', form);
  const [tick, setTick] = useState(0);

  async function load() {
    const msg = await HttpUtil.get('/panel/api/setting/ssl/status', undefined, { silent: true });
    if (msg?.success) setStatus(msg.obj as SSLStatus);
  }

  useEffect(() => {
    // oxlint-disable-next-line react/set-state-in-effect
    void load();
  }, []);

  useEffect(() => {
    if (!status?.running) return;
    const id = window.setInterval(async () => {
      const msg = await HttpUtil.get('/panel/api/setting/ssl/run', undefined, { silent: true });
      if (!msg?.success) return;
      const next = msg.obj as SSLRun;
      setRun(next);
      if (!next.running) {
        window.clearInterval(id);
        await load();
      }
    }, 2000);
    return () => window.clearInterval(id);
  }, [status?.running]);

  async function post(path: string, body?: unknown, okMsg?: string) {
    const msg = await HttpUtil.post(`/panel/api/setting/ssl/${path}`, body, { silent: true });
    if (!msg?.success) {
      messageApi.error(msg?.msg || 'Request failed');
      return false;
    }
    if (okMsg) messageApi.success(okMsg);
    await load();
    return true;
  }

  async function startIssue(values: IssueForm) {
    const msg = await HttpUtil.post('/panel/api/setting/ssl/start', values, { silent: true });
    if (!msg?.success) {
      messageApi.error(msg?.msg || 'Request failed');
      return;
    }
    setRun(null);
    setTick((v) => v + 1);
    await load();
  }

  const columns = useMemo(
    () => [
      {
        title: 'Certificate',
        dataIndex: 'name',
        render: (_: string, row: SSLProfile) => (
          <Space direction="vertical" size={0}>
            <Space>
              <Typography.Text strong>{row.nickname || row.name}</Typography.Text>
              {row.usedByPanel && <Tag color="green">panel</Tag>}
              {row.usedBySub && <Tag color="blue">subscription</Tag>}
            </Space>
            <Typography.Text type="secondary">{row.name}</Typography.Text>
          </Space>
        ),
      },
      {
        title: 'Names',
        render: (_: unknown, row: SSLProfile) => (row.active?.identifiers ?? []).join(', ') || '—',
      },
      {
        title: 'Expires',
        render: (_: unknown, row: SSLProfile) => row.active?.notAfter || '—',
      },
      {
        title: 'Auto-renew',
        render: (_: unknown, row: SSLProfile) => (
          <Switch
            aria-label="Auto-renew"
            checked={row.autoRenew}
            onChange={(v) => post('autoRenew', { profile: row.name, enabled: v })}
          />
        ),
      },
      {
        title: 'Actions',
        render: (_: unknown, row: SSLProfile) => (
          <Space wrap>
            <Button
              size="small"
              onClick={() =>
                post(
                  'useManaged',
                  { profile: row.name, target: 'panel' },
                  'Panel certificate updated',
                )
              }
            >
              Use for panel
            </Button>
            <Button
              size="small"
              onClick={() =>
                post(
                  'useManaged',
                  { profile: row.name, target: 'sub' },
                  'Subscription certificate updated',
                )
              }
            >
              Use for subscription
            </Button>
            <Button
              size="small"
              danger
              onClick={() => post('deleteProfile', { profile: row.name }, 'Certificate deleted')}
            >
              Delete
            </Button>
          </Space>
        ),
      },
    ],
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [],
  );

  const steps = run?.steps ?? [];

  return (
    <Space direction="vertical" size="large" style={{ width: '100%' }}>
      {contextHolder}
      {status?.legacyRenewal && (
        <Alert
          type="warning"
          showIcon
          message="acme.sh cron is also renewing certificates"
          description="Two schedulers can renew into different paths. Remove the legacy acme.sh cron once the panel-managed certificate is active."
        />
      )}
      <Descriptions size="small" column={1} bordered>
        <Descriptions.Item label="Store">{status?.storeRoot ?? '—'}</Descriptions.Item>
        <Descriptions.Item label="Active certificate">{status?.certPath ?? '—'}</Descriptions.Item>
        <Descriptions.Item label="Active key">{status?.keyPath ?? '—'}</Descriptions.Item>
      </Descriptions>
      <Table
        size="small"
        rowKey="name"
        dataSource={status?.profiles ?? []}
        columns={columns}
        pagination={false}
      />
      <Card size="small" title="Issue or renew a certificate">
        <Form
          form={form}
          layout="vertical"
          initialValues={{
            profile: '',
            identifiers: [],
            challenge: 'standalone-domain',
            email: '',
            staging: false,
            keyType: '2048',
            webrootPath: '',
            cloudflareToken: '',
          }}
          onFinish={startIssue}
        >
          <Space size="large" wrap>
            <Form.Item
              name="identifiers"
              label="Domains / IPs"
              rules={[{ required: true, message: 'Enter at least one name' }]}
              style={{ minWidth: 360 }}
            >
              <Select
                mode="tags"
                tagRender={selectTagRender}
                tokenSeparators={[',', ' ']}
                placeholder="vpn.example.com"
              />
            </Form.Item>
            <Form.Item name="challenge" label="Challenge">
              <Select style={{ width: 240 }} options={challengeOptions} />
            </Form.Item>
            <Form.Item name="email" label="Account email">
              <Input placeholder="admin@example.com" />
            </Form.Item>
          </Space>
          <Space size="large" wrap>
            <Form.Item name="keyType" label="Key type">
              <Select
                style={{ width: 150 }}
                options={[
                  { value: '2048', label: 'RSA 2048' },
                  { value: '4096', label: 'RSA 4096' },
                  { value: 'ec-256', label: 'EC 256' },
                  { value: 'ec-384', label: 'EC 384' },
                ]}
              />
            </Form.Item>
            <Form.Item name="staging" label="Staging" valuePropName="checked">
              <Switch />
            </Form.Item>
            {challenge === 'webroot' && (
              <Form.Item name="webrootPath" label="Webroot directory">
                <Input placeholder="/var/www/html" style={{ width: 280 }} />
              </Form.Item>
            )}
            {challenge === 'cloudflare-dns' && (
              <Form.Item name="cloudflareToken" label="Cloudflare API token">
                <Input.Password placeholder="token" style={{ width: 320 }} />
              </Form.Item>
            )}
          </Space>
          <Button type="primary" htmlType="submit" loading={Boolean(status?.running)}>
            {status?.running ? 'Operation running…' : 'Start'}
          </Button>
        </Form>
      </Card>
      {(run || status?.running) && (
        <Card size="small" title={`Run: ${run?.op || status?.running?.op || ''}`}>
          <Space direction="vertical" style={{ width: '100%' }} key={tick}>
            {steps.map((s, i) => {
              const ok = s.OK ?? s.ok ?? true;
              return (
                <Alert
                  key={i}
                  type={ok ? ((s.Warn ?? s.warn) ? 'warning' : 'success') : 'error'}
                  showIcon
                  message={s.Name ?? s.name ?? ''}
                  description={s.Msg ?? s.msg ?? ''}
                />
              );
            })}
            {run?.summary && <Typography.Text>{run.summary}</Typography.Text>}
          </Space>
        </Card>
      )}
      {status?.adoptable && status.adoptable.length > 0 && (
        <Alert
          type="info"
          showIcon
          message={`${status.adoptable.length} existing certificate(s) can be adopted`}
          description="Move the certificate into the managed store to enable automatic renewal and profile assignment."
        />
      )}
    </Space>
  );
}
