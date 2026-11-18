import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";

import { cn } from "@/lib/utils";

const badgeVariants = cva(
  "inline-flex items-center rounded-md border px-2.5 py-0.5 text-xs font-semibold transition-colors focus:outline-none focus:ring-2 focus:ring-ring focus:ring-offset-2",
  {
    variants: {
      variant: {
        default: "border-transparent bg-primary text-primary-foreground shadow hover:bg-primary/80",
        secondary:
          "border-transparent bg-secondary text-secondary-foreground hover:bg-secondary/80",
        destructive:
          "border-transparent bg-destructive text-destructive-foreground shadow hover:bg-destructive/80",
        outline: "text-foreground",
        critical: "border-sev-critical/40 bg-sev-critical/15 text-sev-critical",
        high: "border-sev-high/40 bg-sev-high/15 text-sev-high",
        medium: "border-sev-medium/40 bg-sev-medium/15 text-sev-medium",
        low: "border-sev-low/40 bg-sev-low/15 text-sev-low",
        demo: "whitespace-nowrap border-warning/50 bg-warning/15 text-warning uppercase tracking-wider",
        live: "whitespace-nowrap border-success/50 bg-success/15 text-success uppercase tracking-wider",
        ai: "border-primary/50 bg-primary/15 text-primary",
      },
    },
    defaultVariants: {
      variant: "default",
    },
  },
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLDivElement>, VariantProps<typeof badgeVariants> {}

function Badge({ className, variant, ...props }: BadgeProps) {
  return <div className={cn(badgeVariants({ variant }), className)} {...props} />;
}

export { Badge, badgeVariants };
