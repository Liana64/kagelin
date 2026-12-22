"use client";

import * as React from "react";
import * as DialogPrimitive from "@radix-ui/react-dialog";

import { cn } from "@/lib/utils";
import { useDialogActive } from "@/lib/hooks/useDialogActive";

type DrawerDirection = "top" | "bottom" | "left" | "right";

interface DrawerContextValue {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  direction: DrawerDirection;
}

const DrawerContext = React.createContext<DrawerContextValue>({
  open: false,
  onOpenChange: () => {},
  direction: "bottom",
});

type DrawerProps = React.ComponentProps<typeof DialogPrimitive.Root> & {
  shouldScaleBackground?: boolean;
  direction?: DrawerDirection;
};

const Drawer = ({
  open,
  defaultOpen = false,
  onOpenChange,
  shouldScaleBackground: _shouldScaleBackground,
  direction = "bottom",
  children,
  ...props
}: DrawerProps) => {
  const [uncontrolledOpen, setUncontrolledOpen] = React.useState(defaultOpen);
  const isOpen = open !== undefined ? open : uncontrolledOpen;

  const handleOpenChange = React.useCallback(
    (next: boolean) => {
      if (open === undefined) {
        setUncontrolledOpen(next);
      }
      onOpenChange?.(next);
    },
    [open, onOpenChange],
  );

  useDialogActive(isOpen);

  return (
    <DrawerContext.Provider
      value={{ open: isOpen, onOpenChange: handleOpenChange, direction }}
    >
      <DialogPrimitive.Root
        open={isOpen}
        onOpenChange={handleOpenChange}
        {...props}
      >
        {children}
      </DialogPrimitive.Root>
    </DrawerContext.Provider>
  );
};
Drawer.displayName = "Drawer";

const DrawerTrigger = DialogPrimitive.Trigger;
const DrawerPortal = DialogPrimitive.Portal;
const DrawerClose = DialogPrimitive.Close;

const DrawerOverlay = React.forwardRef<
  React.ElementRef<typeof DialogPrimitive.Overlay>,
  React.ComponentPropsWithoutRef<typeof DialogPrimitive.Overlay>
>(({ className, onClick, ...props }, ref) => (
  <DialogPrimitive.Overlay
    ref={ref}
    className={cn(
      "fixed inset-0 z-50 bg-black/60 data-[state=open]:animate-in data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=open]:fade-in-0 duration-200 data-[state=closed]:duration-150 ease-seijaku will-change-[opacity] motion-reduce:animate-none",
      className,
    )}
    onClick={(e) => {
      e.stopPropagation();
      onClick?.(e);
    }}
    {...props}
  />
));
DrawerOverlay.displayName = "DrawerOverlay";

function isTouchPointer(): boolean {
  if (typeof window === "undefined") return false;
  return (
    window.matchMedia("(pointer: coarse)").matches ||
    !window.matchMedia("(pointer: fine)").matches
  );
}

function preventTouchAutoFocus(event: Event) {
  if (!event.defaultPrevented && isTouchPointer()) {
    event.preventDefault();
  }
}

function blurActiveInput() {
  const activeEl = document.activeElement;
  if (
    activeEl instanceof HTMLInputElement ||
    activeEl instanceof HTMLTextAreaElement ||
    (activeEl instanceof HTMLElement && activeEl.isContentEditable)
  ) {
    activeEl.blur();
  }
}

const DIRECTION_CLASSES: Record<DrawerDirection, string> = {
  bottom:
    "inset-x-0 bottom-0 rounded-t-xl border-t max-h-[85dvh] data-[state=open]:slide-in-from-bottom data-[state=closed]:slide-out-to-bottom",
  top: "inset-x-0 top-0 rounded-b-xl border-b max-h-[85dvh] data-[state=open]:slide-in-from-top data-[state=closed]:slide-out-to-top",
  left: "inset-y-0 left-0 h-full w-3/4 max-w-sm border-r data-[state=open]:slide-in-from-left data-[state=closed]:slide-out-to-left",
  right:
    "inset-y-0 right-0 h-full w-3/4 max-w-sm border-l data-[state=open]:slide-in-from-right data-[state=closed]:slide-out-to-right",
};

type DrawerContentProps = React.ComponentPropsWithoutRef<
  typeof DialogPrimitive.Content
> & {
  overlayClassName?: string;
};

const SWIPE_DISMISS_THRESHOLD = 80;

const DrawerContent = React.forwardRef<
  React.ElementRef<typeof DialogPrimitive.Content>,
  DrawerContentProps
>(
  (
    {
      className,
      overlayClassName,
      children,
      onOpenAutoFocus,
      onEscapeKeyDown,
      onClick,
      style,
      ...props
    },
    ref,
  ) => {
    const { open, onOpenChange, direction } = React.useContext(DrawerContext);
    const [dragY, setDragY] = React.useState(0);
    const dragStartRef = React.useRef<number | null>(null);

    React.useEffect(() => {
      if (!open || !isTouchPointer()) return;
      blurActiveInput();
      const raf = window.requestAnimationFrame(blurActiveInput);
      return () => window.cancelAnimationFrame(raf);
    }, [open]);

    const handlePointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
      if (direction !== "bottom") return;
      dragStartRef.current = e.clientY;
      e.currentTarget.setPointerCapture?.(e.pointerId);
    };

    const handlePointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
      if (dragStartRef.current === null) return;
      const delta = Math.max(0, e.clientY - dragStartRef.current);
      setDragY(delta);
    };

    const finishDrag = () => {
      if (dragStartRef.current === null) return;
      const shouldClose = dragY > SWIPE_DISMISS_THRESHOLD;
      dragStartRef.current = null;
      setDragY(0);
      if (shouldClose) {
        onOpenChange(false);
      }
    };

    const mergedStyle: React.CSSProperties | undefined =
      dragY > 0
        ? {
            ...style,
            transform: `translate3d(0, ${dragY}px, 0)`,
            transition: "none",
          }
        : style;

    return (
      <DrawerPortal>
        <DrawerOverlay className={overlayClassName} />
        <DialogPrimitive.Content
          ref={ref}
          data-slot="drawer-content"
          aria-describedby={props["aria-describedby"]}
          onOpenAutoFocus={(event) => {
            onOpenAutoFocus?.(event);
            preventTouchAutoFocus(event);
          }}
          onEscapeKeyDown={(e) => {
            (
              e as unknown as { detail?: { originalEvent?: KeyboardEvent } }
            )?.detail?.originalEvent?.preventDefault();
            onEscapeKeyDown?.(e);
          }}
          onClick={(e) => {
            e.stopPropagation();
            onClick?.(e);
          }}
          style={mergedStyle}
          className={cn(
            "fixed z-50 flex h-auto w-full flex-col overflow-y-auto border-border-strong bg-card text-card-foreground shadow-none outline-none data-[state=open]:animate-in data-[state=closed]:animate-out duration-200 data-[state=closed]:duration-150 ease-seijaku will-change-transform motion-reduce:animate-none",
            DIRECTION_CLASSES[direction],
            className,
          )}
          {...props}
        >
          {direction === "bottom" && (
            <div
              onPointerDown={handlePointerDown}
              onPointerMove={handlePointerMove}
              onPointerUp={finishDrag}
              onPointerCancel={finishDrag}
              className="mx-auto mt-4 h-2 w-[100px] rounded-full bg-muted shrink-0 touch-none cursor-grab active:cursor-grabbing"
            />
          )}
          {children}
        </DialogPrimitive.Content>
      </DrawerPortal>
    );
  },
);
DrawerContent.displayName = "DrawerContent";

const DrawerHeader = ({
  className,
  ...props
}: React.HTMLAttributes<HTMLDivElement>) => (
  <div
    className={cn("grid gap-1.5 p-4 text-center sm:text-left", className)}
    {...props}
  />
);
DrawerHeader.displayName = "DrawerHeader";

const DrawerFooter = ({
  className,
  ...props
}: React.HTMLAttributes<HTMLDivElement>) => (
  <div
    className={cn("mt-auto flex flex-col gap-2 p-4", className)}
    {...props}
  />
);
DrawerFooter.displayName = "DrawerFooter";

const DrawerTitle = React.forwardRef<
  React.ElementRef<typeof DialogPrimitive.Title>,
  React.ComponentPropsWithoutRef<typeof DialogPrimitive.Title>
>(({ className, ...props }, ref) => (
  <DialogPrimitive.Title
    ref={ref}
    className={cn(
      "text-lg font-semibold leading-none tracking-tight",
      className,
    )}
    {...props}
  />
));
DrawerTitle.displayName = "DrawerTitle";

const DrawerDescription = React.forwardRef<
  React.ElementRef<typeof DialogPrimitive.Description>,
  React.ComponentPropsWithoutRef<typeof DialogPrimitive.Description>
>(({ className, ...props }, ref) => (
  <DialogPrimitive.Description
    ref={ref}
    className={cn("text-sm text-muted-foreground", className)}
    {...props}
  />
));
DrawerDescription.displayName = "DrawerDescription";

export {
  Drawer,
  DrawerPortal,
  DrawerOverlay,
  DrawerTrigger,
  DrawerClose,
  DrawerContent,
  DrawerHeader,
  DrawerFooter,
  DrawerTitle,
  DrawerDescription,
  isTouchPointer,
  preventTouchAutoFocus,
};
