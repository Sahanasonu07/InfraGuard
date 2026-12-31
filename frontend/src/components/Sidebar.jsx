import {
    ShieldCheck,
    LayoutDashboard,
    ScanSearch,
    History,
    LogOut
  } from "lucide-react";

  import { useAuth } from "../context/AuthContext";
  import { useNavigate } from "react-router-dom";

  function Sidebar({ activePage, setActivePage }) {
    const { logout } = useAuth();
    const navigate = useNavigate();

    const menuItems = [
      { name: "Dashboard", icon: LayoutDashboard },
      { name: "Security Scanner", icon: ScanSearch },
      { name: "Scan History", icon: History }
    ];

    const handleLogout = () => {
      logout();
      navigate("/login");
    };

    return (
      <aside className="sidebar">
        <div className="sidebar-brand">
          <ShieldCheck size={30} />
          <h2>InfraGuard</h2>
        </div>

        <p className="sidebar-label">MAIN MENU</p>

        <nav>
          {menuItems.map((item) => {
            const Icon = item.icon;

            return (
              <button
                key={item.name}
                className={`sidebar-link ${
                  activePage === item.name ? "active" : ""
                }`}
                onClick={() => setActivePage(item.name)}
              >
                <Icon size={19} />
                <span>{item.name}</span>
              </button>
            );
          })}
        </nav>

        <button className="sidebar-logout" onClick={handleLogout}>
          <LogOut size={19} />
          <span>Logout</span>
        </button>
      </aside>
    );
  }

  export default Sidebar;
