import { useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  Alert,
  Button,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Space,
  Switch,
  Table,
  Tag,
  message,
} from 'antd';
import type { TableColumnsType } from 'antd';
import { DeleteOutlined, EditOutlined, PlusOutlined } from '@ant-design/icons';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';

import { HttpUtil, SizeFormatter } from '@/utils';
import { setMessageInstance } from '@/utils/messageBus';
import { keys } from '@/api/queryKeys';
import { parseMsg } from '@/utils/zodValidate';
import { ResellerListSchema, type ResellerView } from '@/schemas/management';

const JSON_HEADERS = { headers: { 'Content-Type': 'application/json' } } as const;
const ONE_GB = 1024 ** 3;

interface ResellerFormValues {
  username: string;
  password?: string;
  nickname?: string;
  enable: boolean;
  allowanceGb: number;
  unlimited: boolean;
  daysPerGb: number;
  minCreateGb: number;
  minAddGb: number;
  allowExternalProxy: boolean;
  allowOverview: boolean;
  allowOverviewManage: boolean;
}

async function fetchResellers(): Promise<ResellerView[]> {
  const msg = await HttpUtil.get('/panel/api/resellers', undefined, { silent: true });
  if (!msg?.success) throw new Error(msg?.msg || 'Failed to load resellers');
  const validated = parseMsg(msg, ResellerListSchema, 'resellers');
  return validated.obj ?? [];
}

export default function ResellersTab() {
  const { t } = useTranslation();
  const [messageApi, contextHolder] = message.useMessage();
  const [form] = Form.useForm<ResellerFormValues>();
  const queryClient = useQueryClient();
  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState<ResellerView | null>(null);

  useEffect(() => {
    setMessageInstance(messageApi);
  }, [messageApi]);

  const resellersQuery = useQuery({
    queryKey: keys.management.resellers(),
    queryFn: fetchResellers,
  });
  const resellers = useMemo(() => resellersQuery.data ?? [], [resellersQuery.data]);

  const invalidate = () => queryClient.invalidateQueries({ queryKey: keys.management.resellers() });

  const saveMutation = useMutation({
    mutationFn: async (values: ResellerFormValues) => {
      const body = {
        username: values.username,
        password: values.password ?? '',
        nickname: values.nickname ?? '',
        enable: values.enable,
        allowanceBytes: Math.max(0, Math.round((values.allowanceGb ?? 0) * ONE_GB)),
        unlimited: values.unlimited,
        daysPerGb: values.daysPerGb ?? 0,
        minCreateGb: values.minCreateGb ?? 0,
        minAddGb: values.minAddGb ?? 0,
        allowExternalProxy: values.allowExternalProxy,
        allowOverview: values.allowOverview,
        allowOverviewManage: values.allowOverviewManage,
      };
      const url = editing
        ? `/panel/api/resellers/update/${editing.userId}`
        : '/panel/api/resellers/add';
      return HttpUtil.post(url, body, JSON_HEADERS);
    },
    onSuccess: (msg) => {
      if (!msg.success) return;
      messageApi.success(t('pages.management.saved'));
      setOpen(false);
      form.resetFields();
      invalidate();
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (userId: number) =>
      HttpUtil.post(`/panel/api/resellers/del/${userId}`, undefined, JSON_HEADERS),
    onSuccess: (msg) => {
      if (!msg.success) return;
      messageApi.success(t('pages.management.deleted'));
      invalidate();
    },
  });

  function openCreate() {
    setEditing(null);
    form.resetFields();
    form.setFieldsValue({
      username: '',
      password: '',
      nickname: '',
      enable: true,
      allowanceGb: 100,
      unlimited: false,
      daysPerGb: 0,
      minCreateGb: 0,
      minAddGb: 0,
      allowExternalProxy: false,
      allowOverview: false,
      allowOverviewManage: false,
    });
    setOpen(true);
  }

  function openEdit(reseller: ResellerView) {
    setEditing(reseller);
    form.setFieldsValue({
      username: reseller.username,
      password: '',
      nickname: reseller.nickname ?? '',
      enable: reseller.enable,
      allowanceGb: reseller.allowanceBytes / ONE_GB,
      unlimited: reseller.unlimited,
      daysPerGb: reseller.daysPerGb ?? 0,
      minCreateGb: reseller.minCreateGb ?? 0,
      minAddGb: reseller.minAddGb ?? 0,
      allowExternalProxy: reseller.allowExternalProxy ?? false,
      allowOverview: reseller.allowOverview ?? false,
      allowOverviewManage: reseller.allowOverviewManage ?? false,
    });
    setOpen(true);
  }

  const columns: TableColumnsType<ResellerView> = [
    {
      title: t('username'),
      dataIndex: 'username',
      key: 'username',
      render: (_, reseller) => (
        <Space direction="vertical" size={0}>
          <span>{reseller.username}</span>
          {reseller.nickname ? <span style={{ opacity: 0.65 }}>{reseller.nickname}</span> : null}
        </Space>
      ),
    },
    {
      title: t('pages.management.status'),
      dataIndex: 'enable',
      key: 'enable',
      width: 100,
      render: (enabled: boolean) => (
        <Tag color={enabled ? 'green' : 'red'}>{enabled ? t('enabled') : t('disabled')}</Tag>
      ),
    },
    {
      title: t('pages.management.allowance'),
      key: 'allowance',
      width: 220,
      render: (_, reseller) =>
        reseller.unlimited
          ? t('pages.management.unlimited')
          : `${SizeFormatter.sizeFormat(reseller.availableBytes)} / ${SizeFormatter.sizeFormat(
              reseller.allowanceBytes,
            )}`,
    },
    {
      title: t('pages.management.spent'),
      dataIndex: 'spentBytes',
      key: 'spentBytes',
      width: 130,
      render: (bytes: number) => SizeFormatter.sizeFormat(bytes || 0),
    },
    {
      title: t('menu.clients'),
      dataIndex: 'clientCount',
      key: 'clientCount',
      width: 100,
      render: (count?: number) => count ?? 0,
    },
    {
      title: t('pages.management.actions'),
      key: 'actions',
      width: 150,
      render: (_, reseller) => (
        <Space size="small">
          <Button
            size="small"
            icon={<EditOutlined aria-hidden />}
            onClick={() => openEdit(reseller)}
            aria-label={t('edit')}
          />
          <Popconfirm
            title={t('pages.management.deleteResellerConfirm')}
            okText={t('delete')}
            cancelText={t('cancel')}
            onConfirm={() => deleteMutation.mutate(reseller.userId)}
          >
            <Button
              size="small"
              danger
              icon={<DeleteOutlined aria-hidden />}
              aria-label={t('delete')}
            />
          </Popconfirm>
        </Space>
      ),
    },
  ];

  return (
    <div>
      {contextHolder}
      <Alert
        type="info"
        showIcon
        style={{ marginBottom: 12 }}
        message={t('pages.management.resellersHint')}
      />
      <div style={{ marginBottom: 12 }}>
        <Button type="primary" icon={<PlusOutlined aria-hidden />} onClick={openCreate}>
          {t('pages.management.addReseller')}
        </Button>
      </div>
      <Table<ResellerView>
        rowKey="userId"
        size="small"
        columns={columns}
        dataSource={resellers}
        loading={resellersQuery.isFetching}
        pagination={false}
        scroll={{ x: 900 }}
      />
      <Modal
        open={open}
        title={editing ? t('pages.management.editReseller') : t('pages.management.addReseller')}
        okText={t('save')}
        cancelText={t('cancel')}
        confirmLoading={saveMutation.isPending}
        onCancel={() => setOpen(false)}
        onOk={() => form.submit()}
        destroyOnHidden
        width={720}
      >
        <Form<ResellerFormValues>
          form={form}
          layout="vertical"
          onFinish={(values) => saveMutation.mutate(values)}
        >
          <Form.Item
            name="username"
            label={t('username')}
            rules={[{ required: true, message: t('pages.management.required') }]}
          >
            <Input autoComplete="off" />
          </Form.Item>
          <Form.Item
            name="password"
            label={t('password')}
            rules={editing ? [] : [{ required: true, message: t('pages.management.required') }]}
            extra={editing ? t('pages.management.passwordKeepHint') : undefined}
          >
            <Input.Password autoComplete="new-password" />
          </Form.Item>
          <Form.Item name="nickname" label={t('pages.management.nickname')}>
            <Input />
          </Form.Item>
          <Space size="large" wrap>
            <Form.Item name="enable" label={t('pages.management.status')} valuePropName="checked">
              <Switch />
            </Form.Item>
            <Form.Item
              name="unlimited"
              label={t('pages.management.unlimited')}
              valuePropName="checked"
            >
              <Switch />
            </Form.Item>
          </Space>
          <Space size="large" wrap>
            <Form.Item name="allowanceGb" label={t('pages.management.allowanceGb')}>
              <InputNumber min={0} precision={2} style={{ width: 160 }} />
            </Form.Item>
            <Form.Item name="daysPerGb" label={t('pages.management.daysPerGb')}>
              <InputNumber min={0} style={{ width: 140 }} />
            </Form.Item>
          </Space>
          <Space size="large" wrap>
            <Form.Item name="minCreateGb" label={t('pages.management.minCreateGb')}>
              <InputNumber min={0} style={{ width: 140 }} />
            </Form.Item>
            <Form.Item name="minAddGb" label={t('pages.management.minAddGb')}>
              <InputNumber min={0} style={{ width: 140 }} />
            </Form.Item>
          </Space>
          <Space size="large" wrap>
            <Form.Item
              name="allowExternalProxy"
              label={t('pages.management.allowExternalProxy')}
              valuePropName="checked"
            >
              <Switch />
            </Form.Item>
            <Form.Item
              name="allowOverview"
              label={t('pages.management.allowOverview')}
              valuePropName="checked"
            >
              <Switch />
            </Form.Item>
            <Form.Item
              name="allowOverviewManage"
              label={t('pages.management.allowOverviewManage')}
              valuePropName="checked"
            >
              <Switch />
            </Form.Item>
          </Space>
        </Form>
      </Modal>
    </div>
  );
}
