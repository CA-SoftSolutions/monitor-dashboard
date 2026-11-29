import { redirect } from "next/navigation";
import { isAuthed } from "@/lib/auth";
import { store } from "@/lib/store";
import SecurityClient from "./SecurityClient";

export const dynamic = "force-dynamic";

export default async function SecurityPage() {
  if (!(await isAuthed())) redirect("/login");
  const projects = await store.listProjects();
  return <SecurityClient projects={projects.map((p) => ({ id: p.id, name: p.name }))} />;
}
