import { redirect } from "next/navigation";
import { isAuthed } from "@/lib/auth";
import { store, toPublic } from "@/lib/store";
import ProjectDetail from "./ProjectDetail";

export const dynamic = "force-dynamic";

export default async function ProjectPage({ params }: { params: Promise<{ id: string }> }) {
  if (!(await isAuthed())) redirect("/login");
  const { id } = await params;
  const p = await store.getProject(id);
  if (!p) redirect("/");
  const pub = toPublic(p);
  return (
    <ProjectDetail
      project={{ ...pub, status: await store.statusOf(pub), authFailures: await store.authFailureCount(id) }}
    />
  );
}
