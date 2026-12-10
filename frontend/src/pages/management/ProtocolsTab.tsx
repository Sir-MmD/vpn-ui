import { useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Alert, Button, Input, Modal, Space, Table, Tag, Tooltip, message } from 'antd';
import type { TableColumnsType } from 'antd';
import { CheckCircleOutlined } from '@ant-design/icons';
import { useQuery } from '@tanstack/react-query';

import { HttpUtil } from '@/utils';
import { setMessageInstance } from '@/utils/messageBus';
import { keys } from '@/api/queryKeys';
import { parseMsg } from '@/utils/zodValidate';
import { ProtocolListSchema, type ProtocolDefinition } from '@/schemas/management';

const JSON_HEADERS = { headers: { 'Content-Type': 'application/json' } } as const;

async function fetchProtocols(): Promise<ProtocolDefinition[]> {
  const msg = await HttpUtil.get('/panel/api/protocols', undefined, { silent: true });
  if (!msg?.success) throw new Error(msg?.msg || 'Failed to load protocols');
  const validated = parseMsg(msg, ProtocolListSchema, 'protocols');
  return validated.obj ?? [];
}

export default function ProtocolsTab() {
  const { t } = useTranslation();
  const [messageApi, contextHolder] = message.useMessage();
  const [target, setTarget] = useState<ProtocolDefinition | null>(null);
  const [settingsText, setSettingsText] = useState('{}');
  const [validating, setValidating] = useState(false);
  const [result, setResult] = useState<{ ok: boolean; text: string } | null>(null);

  useEffect(() => {
    setMessageInstance(messageApi);
  }, [messageApi]);

  const protocolsQuery = useQuery({
    queryKey: keys.management.protocols(),
    queryFn: fetchProtocols,
  });
  const protocols = useMemo(() => protocolsQuery.data ?? [], [protocolsQuery.data]);

  function openValidate(protocol: ProtocolDefinition) {
    setTarget(protocol);
    setSettingsText('{}');
    setResult(null);
  }

  async function validate() {
    if (!target) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(settingsText);
    } catch {
      setResult({ ok: false, text: t('pages.management.invalidJson') });
      return;
    }
    setValidating(true);
    setResult(null);
    try {
      const msg = await HttpUtil.post(
        `/panel/api/protocols/${encodeURIComponent(target.protocol)}/validate`,
        { settings: parsed },
        { ...JSON_HEADERS, silent: true },
      );
      setResult({
        ok: msg.success,
        text: msg.success ? t('pages.management.validSettings') : msg.msg,
      });
    } finally {
      setValidating(false);
    }
  }

  const columns: TableColumnsType<ProtocolDefinition> = [
    {
      title: t('pages.management.protocol'),
      key: 'protocol',
      render: (_, protocol) => (
        <Space direction="vertical" size={0}>
          <span>{protocol.name}</span>
          <code style={{ opacity: 0.65 }}>{protocol.protocol}</code>
        </Space>
      ),
    },
    {
      title: t('pages.management.backend'),
      dataIndex: 'backend',
      key: 'backend',
      width: 110,
      render: (backend?: string) => (backend ? <Tag>{backend}</Tag> : '—'),
    },
    {
      title: t('pages.management.direction'),
      key: 'direction',
      width: 150,
      render: (_, protocol) => (
        <Space size={4}>
          {protocol.inbound ? <Tag color="blue">IN</Tag> : null}
          {protocol.outbound ? <Tag color="purple">OUT</Tag> : null}
        </Space>
      ),
    },
    {
      title: t('pages.management.defaultPort'),
      dataIndex: 'defaultPort',
      key: 'defaultPort',
      width: 110,
      render: (port?: number) => port || '—',
    },
    {
      title: t('pages.management.root'),
      dataIndex: 'needsRoot',
      key: 'needsRoot',
      width: 90,
      render: (needsRoot?: boolean) => (needsRoot ? <Tag color="orange">root</Tag> : '—'),
    },
    {
      title: t('pages.management.status'),
      dataIndex: 'ready',
      key: 'ready',
      width: 130,
      render: (ready: boolean) => (
        <Tag color={ready ? 'green' : 'gold'}>
          {ready ? t('pages.management.ready') : t('pages.management.pending')}
        </Tag>
      ),
    },
    {
      title: t('pages.management.actions'),
      key: 'actions',
      width: 150,
      render: (_, protocol) => (
        <Tooltip title={protocol.description}>
          <Button
            size="small"
            icon={<CheckCircleOutlined aria-hidden />}
            onClick={() => openValidate(protocol)}
          >
            {t('pages.management.validate')}
          </Button>
        </Tooltip>
      ),
    },
  ];

  return (
    <div>
      {contextHolder}
      <Alert
        type="warning"
        showIcon
        style={{ marginBottom: 12 }}
        message={t('pages.management.protocolsHint')}
      />
      <Table<ProtocolDefinition>
        rowKey="protocol"
        size="small"
        columns={columns}
        dataSource={protocols}
        loading={protocolsQuery.isFetching}
        pagination={false}
        scroll={{ x: 900 }}
      />
      <Modal
        open={target !== null}
        title={
          target
            ? `${t('pages.management.validate')}: ${target.name}`
            : t('pages.management.validate')
        }
        okText={t('pages.management.validate')}
        cancelText={t('close')}
        confirmLoading={validating}
        onCancel={() => setTarget(null)}
        onOk={validate}
        destroyOnHidden
        width={620}
      >
        <p>{target?.description}</p>
        <Input.TextArea
          value={settingsText}
          onChange={(event) => setSettingsText(event.target.value)}
          autoSize={{ minRows: 8, maxRows: 18 }}
          spellCheck={false}
          aria-label={t('jsonEditor')}
          style={{ fontFamily: 'monospace' }}
        />
        {result ? (
          <Alert
            style={{ marginTop: 12 }}
            type={result.ok ? 'success' : 'error'}
            showIcon
            message={result.text}
          />
        ) : null}
      </Modal>
    </div>
  );
}
