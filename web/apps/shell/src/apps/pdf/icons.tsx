import type { ReactNode, SVGProps } from "react";

type IconProps = SVGProps<SVGSVGElement> & { size?: number };

function icon(paths: ReactNode) {
  return function Icon({ size = 16, ...rest }: IconProps) {
    return (
      <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round" aria-hidden {...rest}>
        {paths}
      </svg>
    );
  };
}

export const UndoIcon = icon(<path d="M9 14 4 9l5-5M4 9h11a5 5 0 0 1 0 10h-3" />);
export const RedoIcon = icon(<path d="m15 14 5-5-5-5M20 9H9a5 5 0 0 0 0 10h3" />);
export const RotateLeftIcon = icon(<path d="M3 4v6h6M3.5 13a8.5 8.5 0 1 0 2.2-7.3L3 10" />);
export const RotateRightIcon = icon(<path d="M21 4v6h-6M20.5 13a8.5 8.5 0 1 1-2.2-7.3L21 10" />);
export const ZoomInIcon = icon(<path d="M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4M11 8v6M8 11h6" />);
export const ZoomOutIcon = icon(<path d="M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4M8 11h6" />);
export const CursorIcon = icon(<path d="M5 3l14 7-6 2-2 6z" />);
export const HighlightIcon = icon(<path d="m9 11 6-6 4 4-6 6M9 11l-4 4v3h3l5-5M4 21h16" />);
export const UnderlineIcon = icon(<path d="M7 4v6a5 5 0 0 0 10 0V4M5 20h14" />);
export const TextBoxIcon = icon(<path d="M4 6V4h16v2M12 4v16M9 20h6" />);
export const NoteIcon = icon(<path d="M5 4h14v11l-5 5H5zM14 20v-5h5" />);
export const ImageIcon = icon(<path d="M4 5h16v14H4zM4 16l5-5 4 4 3-3 4 4M15 9h.01" />);
export const PenIcon = icon(<path d="m14 4 6 6L9 21H3v-6zM3 21c3-3 6-1 9-4" />);
export const PagesIcon = icon(<path d="M8 3h11v15H8zM5 6v15h11" />);
export const SearchIcon = icon(<path d="M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4" />);
export const SaveIcon = icon(<path d="M5 3h11l3 3v15H5zM8 3v5h7V3M8 21v-7h8v7" />);
export const InsertIcon = icon(<path d="M7 3h10v18H7zM12 9v6M9 12h6" />);
export const SplitIcon = icon(<path d="M6 3h12M6 21h12M12 7v10M8 11l4-4 4 4" />);
export const ShieldCheckIcon = icon(<path d="M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6zM8.5 12l2.5 2.5 4.5-5" />);
export const ShieldAlertIcon = icon(<path d="M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6zM12 8v5M12 16h.01" />);
export const ArrowUpIcon = icon(<path d="M12 19V5M6 11l6-6 6 6" />);
export const ArrowDownIcon = icon(<path d="M12 5v14M6 13l6 6 6-6" />);
