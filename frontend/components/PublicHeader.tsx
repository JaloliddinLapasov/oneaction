import Link from "next/link";
import Preferences from "./Preferences";

export default function PublicHeader() {
  return (
    <header className="nav">
      <Link href="/" className="brand">ONEAction</Link>
      <Preferences />
    </header>
  );
}
