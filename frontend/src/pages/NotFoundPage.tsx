import { Link } from "react-router-dom";

import { EmptyState } from "../components/ui";

export function NotFoundPage() {
  return (
    <EmptyState title="This page does not exist.">
      <Link to="/" className="font-medium text-slate-900 underline">Go to the overview</Link>
    </EmptyState>
  );
}
