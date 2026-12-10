import { useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  Alert,
  Button,
  Checkbox,
  Form,
  Input,
  Modal,
  Popconfirm,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Tooltip,
  message,
} from 'antd';
import type { TableColumnsType } from 'antd';
import { DeleteOutlined, EditOutlined, PlusOutlined } from '@ant-design/icons';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';

import { HttpUtil } from '@/utils';
import { setMessageInstance } from '@/utils/messageBus';
import { selectTagRender } from '@/components/form';
import { keys } from '@/api/queryKeys';
import { parseMsg } from '@/utils/zodValidate';
import { useInboundOptions } from '@/api/queries/useInboundOptions';
import { ADMIN_PERMISSIONS, AdminListSchema, type AdminView } from '@/schemas/management';

const JSON_HEADERS = { headers: { 'Content-Type': 'application/json' } } as const;

interface AdminFormValues {
  username: string;
  password?: string;
  nickname?: string;
  enable: boolean;
  isSuperAdmin: boolean;
  permissions: string[];
  inboundIds: number[];
}

async function fetchAdmins(): Promise<AdminView[]> {
  const msg = await HttpUtil.get('/panel/api/admins', undefined, { silent: true });
  if (!msg?.success) throw new Error(msg?.msg || 'Failed to load admins');
  const validated = parseMsg(msg, AdminListSchema, 'admins');
  return validated.obj ?? [];
}

export default function AdminsTab() {
  const { t } = useTranslation();
  const [messageApi, contextHolder] = message.useMessage();
  const [form] = Form.useForm<AdminFormValues>();
  const queryClient = useQueryClient();
  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState<AdminView | null>(null);

  useEffect(() => {
    setMessageInstance(messageApi);
  }, [messageApi]);

  const adminsQuery = useQuery({ queryKey: keys.management.admins(), queryFn: fetchAdmins });
  const admins = useMemo(() => adminsQuery.data ?? [], [adminsQuery.data]);
  const inboundOptionsQuery = useInboundOptions();
  const inboundOptions = useMemo(
    () =>
      (inboundOptionsQuery.data ?? []).map((inbound) => ({
        value: inbound.id,
        label: inbound.remark ? `${inbound.remark} (#${inbound.id})` : `#${inbound.id}`,
      })),
    [inboundOptionsQuery.data],
  );

  const invalidate = () => queryClient.invalidateQueries({ queryKey: keys.management.admins() });

  const saveMutation = useMutation({
    mutationFn: async (values: AdminFormValues) => {
      const body = {
        username: values.username,
        password: values.password ?? '',
        nickname: values.nickname ?? '',
        enable: values.enable,
        isSuperAdmin: values.isSuperAdmin,
        permissions: values.permissions ?? [],
        inboundIds: values.inboundIds ?? [],
      };
      const url = editing ? `/panel/api/admins/update/${editing.id}` : '/panel/api/admins/add';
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
    mutationFn: (id: number) =>
      HttpUtil.post(`/panel/api/admins/del/${id}`, undefined, JSON_HEADERS),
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
      isSuperAdmin: false,
      permissions: ['accessInbounds', 'createClient', 'editClient', 'deleteClient'],
      inboundIds: [],
    });
    setOpen(true);
  }

  function openEdit(admin: AdminView) {
    setEditing(admin);
    form.setFieldsValue({
      username: admin.username,
      password: '',
      nickname: admin.nickname ?? '',
      enable: admin.enable,
      isSuperAdmin: admin.isSuperAdmin,
      permissions: admin.permissions ?? [],
      inboundIds: admin.inboundIds ?? [],
    });
    setOpen(true);
  }

  const columns: TableColumnsType<AdminView> = [
    {
      title: t('username'),
      dataIndex: 'username',
      key: 'username',
      render: (_, admin) => (
        <Space direction="vertical" size={0}>
          <span>{admin.username}</span>
          {admin.nickname ? <span style={{ opacity: 0.65 }}>{admin.nickname}</span> : null}
        </Space>
      ),
    },
    {
      title: t('pages.management.role'),
      key: 'role',
      width: 140,
      render: (_, admin) =>
        admin.isSuperAdmin ? (
          <Tag color="gold">{t('pages.management.superAdmin')}</Tag>
        ) : (
          <Tag>{t('pages.management.admin')}</Tag>
        ),
    },
    {
      title: t('pages.management.status'),
      dataIndex: 'enable',
      key: 'enable',
      width: 110,
      render: (enabled: boolean) => (
        <Tag color={enabled ? 'green' : 'red'}>{enabled ? t('enabled') : t('disabled')}</Tag>
      ),
    },
    {
      title: t('pages.management.twoFactor'),
      dataIndex: 'twoFactorEnable',
      key: 'twoFactorEnable',
      width: 110,
      render: (enabled?: boolean) => (enabled ? <Tag color="green">2FA</Tag> : '—'),
    },
    {
      title: t('pages.management.permissionsLabel'),
      dataIndex: 'permissions',
      key: 'permissions',
      width: 130,
      render: (permissions: string[] | undefined) => (
        <Tooltip title={(permissions ?? []).join(', ')}>
          <span>{permissions?.length ?? 0}</span>
        </Tooltip>
      ),
    },
    {
      title: t('menu.inbounds'),
      dataIndex: 'inboundCount',
      key: 'inboundCount',
      width: 110,
      render: (count?: number) => count ?? 0,
    },
    {
      title: t('pages.management.actions'),
      key: 'actions',
      width: 150,
      render: (_, admin) => (
        <Space size="small">
          <Button
            size="small"
            icon={<EditOutlined aria-hidden />}
            onClick={() => openEdit(admin)}
            aria-label={t('edit')}
          />
          <Popconfirm
            title={t('pages.management.deleteAdminConfirm')}
            okText={t('delete')}
            cancelText={t('cancel')}
            onConfirm={() => deleteMutation.mutate(admin.id)}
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
        message={t('pages.management.adminsHint')}
      />
      <div style={{ marginBottom: 12 }}>
        <Button type="primary" icon={<PlusOutlined aria-hidden />} onClick={openCreate}>
          {t('pages.management.addAdmin')}
        </Button>
      </div>
      <Table<AdminView>
        rowKey="id"
        size="small"
        columns={columns}
        dataSource={admins}
        loading={adminsQuery.isFetching}
        pagination={false}
        scroll={{ x: 800 }}
      />
      <Modal
        open={open}
        title={editing ? t('pages.management.editAdmin') : t('pages.management.addAdmin')}
        okText={t('save')}
        cancelText={t('cancel')}
        confirmLoading={saveMutation.isPending}
        onCancel={() => setOpen(false)}
        onOk={() => form.submit()}
        destroyOnHidden
        width={640}
      >
        <Form<AdminFormValues>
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
            {editing ? (
              <Form.Item
                name="isSuperAdmin"
                label={t('pages.management.superAdmin')}
                valuePropName="checked"
              >
                <Switch />
              </Form.Item>
            ) : null}
          </Space>
          <Form.Item name="permissions" label={t('pages.management.permissionsLabel')}>
            <Checkbox.Group
              options={ADMIN_PERMISSIONS.map((permission) => ({
                value: permission.slug,
                label: t(permission.labelKey, { defaultValue: permission.slug }),
              }))}
            />
          </Form.Item>
          <Form.Item name="inboundIds" label={t('menu.inbounds')}>
            <Select
              mode="multiple"
              allowClear
              options={inboundOptions}
              tagRender={selectTagRender}
            />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
}
