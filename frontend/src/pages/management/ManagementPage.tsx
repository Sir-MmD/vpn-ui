import { lazy, useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router';
import { Button, ConfigProvider, Layout, Result, Spin, Tabs, Typography } from 'antd';
import { SafetyOutlined } from '@ant-design/icons';

import { useTheme } from '@/hooks/useTheme';
import { usePageTitle } from '@/hooks/usePageTitle';
import { useCurrentUser } from '@/api/queries/useCurrentUser';
import AppSidebar from '@/layouts/AppSidebar';

const AdminsTab = lazy(() => import('./AdminsTab'));
const ResellersTab = lazy(() => import('./ResellersTab'));
const ProtocolsTab = lazy(() => import('./ProtocolsTab'));

export default function ManagementPage() {
  usePageTitle();
  const { t } = useTranslation();
  const navigate = useNavigate();
  const { isDark, isUltra, antdThemeConfig } = useTheme();
  const currentUser = useCurrentUser();

  const pageClass = useMemo(() => {
    const classes = ['management-page'];
    if (isDark) classes.push('is-dark');
    if (isUltra) classes.push('is-ultra');
    return classes.join(' ');
  }, [isDark, isUltra]);

  const tabs = useMemo(
    () => [
      {
        key: 'admins',
        label: t('pages.management.admins'),
        children: <AdminsTab />,
      },
      {
        key: 'resellers',
        label: t('pages.management.resellers'),
        children: <ResellersTab />,
      },
      {
        key: 'protocols',
        label: t('pages.management.protocols'),
        children: <ProtocolsTab />,
      },
    ],
    [t],
  );

  const loading = currentUser.isPending;
  const superAdmin = currentUser.data?.isSuperAdmin === true;

  return (
    <ConfigProvider theme={antdThemeConfig}>
      <Layout className={pageClass}>
        <AppSidebar />
        <Layout className="content-shell">
          <Layout.Content id="content-layout" className="content-area">
            <Spin aria-live="off" spinning={loading} delay={200} size="large">
              {loading ? (
                <div className="loading-spacer" />
              ) : !superAdmin ? (
                <Result
                  status="403"
                  icon={<SafetyOutlined aria-hidden />}
                  title={t('pages.management.accessDenied')}
                  subTitle={t('pages.management.accessDeniedHint')}
                  extra={
                    <Button type="primary" onClick={() => navigate('/')}>
                      {t('pages.management.backToDashboard')}
                    </Button>
                  }
                />
              ) : (
                <>
                  <Typography.Title level={4} style={{ marginTop: 0 }}>
                    {t('pages.management.title')}
                  </Typography.Title>
                  <Tabs items={tabs} destroyOnHidden />
                </>
              )}
            </Spin>
          </Layout.Content>
        </Layout>
      </Layout>
    </ConfigProvider>
  );
}
