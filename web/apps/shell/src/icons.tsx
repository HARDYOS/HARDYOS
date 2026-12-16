import type { SVGProps } from "react";

type IconProps = SVGProps<SVGSVGElement> & { size?: number };

function svg(paths: React.ReactNode, defaultStroke = 1.8) {
  return function Icon({ size = 18, strokeWidth, ...rest }: IconProps) {
    return (
      <svg
        width={size}
        height={size}
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth={strokeWidth ?? defaultStroke}
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden={rest["aria-label"] ? undefined : true}
        role={rest["aria-label"] ? "img" : undefined}
        {...rest}
      >
        {paths}
      </svg>
    );
  };
}

export const FolderIcon = svg(<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z" />);
export const StorageIcon = svg(
  <>
    <ellipse cx="12" cy="5" rx="8" ry="3" />
    <path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5" />
    <path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3" />
  </>,
);
export const SlidersIcon = svg(
  <>
    <path d="M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12" />
    <circle cx="16" cy="6" r="2" />
    <circle cx="10" cy="12" r="2" />
    <circle cx="18" cy="18" r="2" />
  </>,
);
export const BagIcon = svg(
  <>
    <path d="M6 7h12l1 13H5z" />
    <path d="M9 7a3 3 0 0 1 6 0" />
  </>,
);
export const TerminalIcon = svg(
  <>
    <rect x="3" y="4" width="18" height="16" rx="2" />
    <path d="M7 9l3 3-3 3M13 15h4" />
  </>,
);
export const ActivityIcon = svg(<path d="M3 12h4l3-8 4 16 3-8h4" />);
export const ListIcon = svg(<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01" />);
export const BellIcon = svg(
  <>
    <path d="M6 16v-5a6 6 0 0 1 12 0v5l2 2H4z" />
    <path d="M10 21h4" />
  </>,
);
export const SearchIcon = svg(
  <>
    <circle cx="11" cy="11" r="7" />
    <path d="M20 20l-3.5-3.5" />
  </>,
);
export const GridIcon = svg(
  <>
    <rect x="3" y="3" width="7" height="7" rx="2" />
    <rect x="14" y="3" width="7" height="7" rx="2" />
    <rect x="3" y="14" width="7" height="7" rx="2" />
    <rect x="14" y="14" width="7" height="7" rx="2" />
  </>,
);
export const UsersIcon = svg(
  <>
    <circle cx="9" cy="8" r="3" />
    <path d="M3 20c0-3.3 2.7-6 6-6s6 2.7 6 6M16 5a3 3 0 0 1 0 6M18 14c2 .8 3 3 3 6" />
  </>,
);
export const CpuIcon = svg(
  <>
    <rect x="6" y="6" width="12" height="12" rx="2" />
    <path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4" />
  </>,
);
/** A graphics card: board, fan and bracket. */
export const GpuIcon = svg(
  <>
    <rect x="2" y="6" width="17" height="11" rx="2" />
    <circle cx="9" cy="11.5" r="3" />
    <path d="M19 9h3M19 14h3M5 17v3M14 17v3" />
  </>,
);
export const DomainIcon = svg(
  <>
    <rect x="9" y="3" width="6" height="5" rx="1" />
    <rect x="3" y="16" width="6" height="5" rx="1" />
    <rect x="15" y="16" width="6" height="5" rx="1" />
    <path d="M12 8v4M6 16v-2h12v2" />
  </>,
);
export const ShieldIcon = svg(<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z" />);
export const InfoIcon = svg(
  <>
    <circle cx="12" cy="12" r="9" />
    <path d="M12 11v5M12 8h.01" />
  </>,
);
export const PlusIcon = svg(<path d="M12 5v14M5 12h14" />, 2);
export const TrashIcon = svg(<path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3" />);
export const EditIcon = svg(<path d="M4 20h4L19 9l-4-4L4 16zM14 6l4 4" />);
export const RefreshIcon = svg(<path d="M20 11a8 8 0 0 0-14.9-3M4 4v4h4M4 13a8 8 0 0 0 14.9 3M20 20v-4h-4" />);
export const KeyIcon = svg(
  <>
    <circle cx="8" cy="15" r="4" />
    <path d="M11 12l9-9M17 6l3 3M14 9l2 2" />
  </>,
);
export const LogoutIcon = svg(<path d="M15 4h4a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1h-4M10 17l-5-5 5-5M5 12h11" />);
export const CameraIcon = svg(
  <>
    <path d="M4 8h3l2-3h6l2 3h3v11H4z" />
    <circle cx="12" cy="13" r="3.5" />
  </>,
);
export const MailIcon = svg(
  <>
    <rect x="3" y="5" width="18" height="14" rx="2" />
    <path d="M3 7l9 6 9-6" />
  </>,
);
export const PhotoIcon = svg(
  <>
    <rect x="3" y="4" width="18" height="16" rx="3" />
    <circle cx="15.5" cy="9" r="1.8" />
    <path d="M3.5 17l5.5-6 4.5 5 2.5-2.5 4.5 4.5" />
  </>,
);
export const CalendarIcon = svg(
  <>
    <rect x="3" y="5" width="18" height="16" rx="2" />
    <path d="M3 10h18M8 3v4M16 3v4" />
  </>,
);
export const DiskIcon = svg(
  <>
    <rect x="3" y="4" width="18" height="16" rx="2" />
    <circle cx="12" cy="12" r="4" />
    <path d="M12 12h.01M17 17h.01" />
  </>,
);
export const LayersIcon = svg(<path d="M12 3l9 5-9 5-9-5zM3 13l9 5 9-5M3 17l9 5 9-5" />);
export const PauseIcon = svg(<path d="M8 5v14M16 5v14" />, 2.2);
export const PlayIcon = svg(<path d="M7 5l12 7-12 7z" />);
export const StopIcon = svg(<rect x="6" y="6" width="12" height="12" rx="2" />);
export const AlertIcon = svg(<path d="M12 3l9 16H3zM12 10v4M12 17h.01" />);
export const CheckIcon = svg(<path d="M5 12l5 5 9-10" />, 2.2);
export const LockIcon = svg(
  <>
    <rect x="5" y="11" width="14" height="10" rx="2" />
    <path d="M8 11V8a4 4 0 0 1 8 0v3" />
  </>,
);
export const PowerIcon = svg(<path d="M12 3v9M6.3 6.3a8 8 0 1 0 11.4 0" />);
export const RestartIcon = svg(<path d="M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7" />);
export const NetworkIcon = svg(
  <>
    <circle cx="12" cy="12" r="9" />
    <path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18" />
  </>,
);
export const ExternalIcon = svg(<path d="M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5" />);
export const UploadIcon = svg(<path d="M12 21V9M7 14l5-5 5 5M4 5h16" />);
export const GlobeIcon = svg(
  <>
    <circle cx="12" cy="12" r="9" />
    <path d="M3 12h18M12 3c2.5 2.7 3.8 5.7 3.8 9s-1.3 6.3-3.8 9c-2.5-2.7-3.8-5.7-3.8-9S9.5 5.7 12 3z" />
  </>,
);
export const ShareIcon = svg(<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v3M3 7v10a2 2 0 0 0 2 2h6M15 19h6M18 16l3 3-3 3" />);
// Virtual machines
export const VMIcon = svg(
  <>
    <rect x="3" y="4" width="18" height="12" rx="2" />
    <path d="M8 20h8M12 16v4M7 8h4M7 11h7" />
  </>,
);
export const ScreenIcon = svg(
  <>
    <rect x="3" y="4" width="18" height="13" rx="2" />
    <path d="M9 21h6M12 17v4" />
  </>,
);
export const DiscIcon = svg(
  <>
    <circle cx="12" cy="12" r="9" />
    <circle cx="12" cy="12" r="2.5" />
  </>,
);
export const MemoryIcon = svg(
  <>
    <rect x="3" y="7" width="18" height="10" rx="1.5" />
    <path d="M7 10v4M11 10v4M15 10v4M6 17v3M18 17v3" />
  </>,
);
export const WindowsIcon = svg(<path d="M4 5.5l7-1v7H4zM13 4.2l7-1.2v8.5h-7zM4 12.5h7v7l-7-1zM13 12.5h7V21l-7-1.2z" />);
export const PenguinIcon = svg(
  <>
    <path d="M12 3c-2.5 0-4 2-4 5v3c-1.5 1.5-3 4-3 6.5 0 1.5 1 2.5 3 2.5h8c2 0 3-1 3-2.5 0-2.5-1.5-5-3-6.5V8c0-3-1.5-5-4-5z" />
    <path d="M10 8h.01M14 8h.01M11 10.5h2" />
  </>,
);
export const GamepadIcon = svg(
  <>
    <path d="M6 8h12a4 4 0 0 1 3.9 4.9l-1 4.2a2.5 2.5 0 0 1-4.3 1L15 16H9l-1.6 2.1a2.5 2.5 0 0 1-4.3-1l-1-4.2A4 4 0 0 1 6 8z" />
    <path d="M8 11v3M6.5 12.5h3M15 12h.01M17 13.5h.01" />
  </>,
);
export const HomeIcon = svg(<path d="M3 11l9-7 9 7M5 9.5V20h5v-6h4v6h5V9.5" />);
export const RouterIcon = svg(
  <>
    <rect x="3" y="13" width="18" height="7" rx="2" />
    <path d="M7 16.5h.01M11 16.5h.01M8 13l-2-6M16 13l2-6M9 7a4 4 0 0 1 6 0" />
  </>,
);
export const BoxIcon = svg(<path d="M12 3l8 4.5v9L12 21l-8-4.5v-9zM12 12l8-4.5M12 12v9M12 12L4 7.5" />);
export const KeyboardIcon = svg(
  <>
    <rect x="2" y="6" width="20" height="12" rx="2" />
    <path d="M6 10h.01M10 10h.01M14 10h.01M18 10h.01M7 14h10" />
  </>,
);
export const ExpandIcon = svg(<path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5" />);
export const ClipboardIcon = svg(
  <>
    <rect x="6" y="4" width="12" height="17" rx="2" />
    <path d="M9 4V3h6v1M9 9h6M9 13h6" />
  </>,
);
export const DownloadIcon = svg(<path d="M12 3v12M7 10l5 5 5-5M4 19h16" />);
export const SpeakerIcon = svg(<path d="M4 9h4l5-4v14l-5-4H4zM16.5 8.5a5 5 0 0 1 0 7M19 6a8.5 8.5 0 0 1 0 12" />);
export const MuteIcon = svg(<path d="M4 9h4l5-4v14l-5-4H4zM17 9l5 6M22 9l-5 6" />);
export const UsbIcon = svg(<path d="M12 3v15M9 6l3-3 3 3M12 13l-4-2V8M12 15l4-2v-2M12 18a2 2 0 1 0 0 4 2 2 0 0 0 0-4" />);
export const TemplateIcon = svg(<path d="M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM16.5 13v7M13 16.5h7" />);
export const DocumentIcon = svg(<path d="M6 3h8l4 4v14H6zM14 3v4h4M9 12h6M9 16h6" />);
export const NotesIcon = svg(<path d="M5 4h11l3 3v13H5zM8 9h8M8 13h8M8 17h5" />);
export const CloudUpIcon = svg(
  <>
    <path d="M7 18h10a4 4 0 0 0 .5-7.97A6 6 0 0 0 6.1 9.5 4.25 4.25 0 0 0 7 18z" />
    <path d="M12 11v5M9.5 13.5 12 11l2.5 2.5" />
  </>,
);
export const BucketIcon = svg(
  <>
    <path d="M4 7h16l-1.6 11.2a2 2 0 0 1-2 1.8H7.6a2 2 0 0 1-2-1.8z" />
    <ellipse cx="12" cy="7" rx="8" ry="2.5" />
    <path d="M6.2 12h11.6" />
  </>,
);
