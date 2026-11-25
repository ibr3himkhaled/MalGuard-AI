import { Button as ButtonPrimitive } from "@base-ui/react/button"
import { cva, type VariantProps } from "class-variance-authority"
import { cn } from "@/lib/utils"

const buttonVariants = cva(
  "mg-btn",
  {
    variants: {
      variant: {
        default: "mg-btn-primary",
        outline: "mg-btn-outline",
        secondary: "mg-btn-outline",
        ghost: "mg-btn-ghost",
        destructive: "mg-btn-danger",
        link: "mg-btn-link",
      },
      size: {
        default: "",
        xs: "mg-btn-sm",
        sm: "mg-btn-sm",
        lg: "mg-btn-lg",
        icon: "mg-btn-icon",
        "icon-xs": "mg-btn-icon-sm",
        "icon-sm": "mg-btn-icon-sm",
        "icon-lg": "mg-btn-lg",
      },
    },
    defaultVariants: {
      variant: "default",
      size: "default",
    },
  }
)

function Button({
  className,
  variant = "default",
  size = "default",
  ...props
}: ButtonPrimitive.Props & VariantProps<typeof buttonVariants>) {
  return (
    <ButtonPrimitive
      data-slot="button"
      className={cn(buttonVariants({ variant, size, className }))}
      {...props}
    />
  )
}

export { Button, buttonVariants }
