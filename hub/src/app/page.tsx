import { redirect } from "next/navigation";
import { isAuthed } from "@/lib/auth";
import { store } from "@/lib/store";
import Dashboard from "./Dashboard";

export const dynamic = "force-dynamic";

export default async function Home() {
  if (!(await isAuthed())) redirect("/login");

  const list = await store.listProjects();
  const projects = await Promise.all(list.map(async (p) => ({
    ...p,
    status: await store.statusOf(p),
    authFailures: await store.authFailureCount(p.id),
  })));
  const audit = await store.getAudit(50);

  return <Dashboard initialProjects={projects} initialAudit={audit} />;
}
