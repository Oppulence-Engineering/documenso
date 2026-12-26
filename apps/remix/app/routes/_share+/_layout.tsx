import { Outlet } from 'react-router';

import { AppFooter } from '~/components/general/app-footer';

export default function Layout() {
  return (
    <main className="relative flex min-h-screen flex-col items-center justify-between overflow-hidden px-4 py-12 md:p-12 lg:p-24">
      <div className="relative flex w-full flex-1 flex-col items-center justify-center">
        <Outlet />
      </div>

      <AppFooter />
    </main>
  );
}
