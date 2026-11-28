import { redirect } from "next/navigation";
import { isAuthed } from "@/lib/auth";
import LoginForm from "./LoginForm";

export const dynamic = "force-dynamic";

export default async function LoginPage() {
  if (await isAuthed()) redirect("/");
  return (
    <div className="login-wrap">
      <div className="login-card">
        <h1>SiteMonitor</h1>
        <p>Sign in to the dashboard</p>
        <LoginForm />
      </div>
    </div>
  );
}
