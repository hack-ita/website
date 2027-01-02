import { Collection } from "tinacms";

const About: Collection = {
  name: "about",
  label: "About Page",

  // MUST be a directory
  path: "content/about",
  format: "md",

  // Single-file only
  match: {
    include: "_index",
  },

  ui: {
    allowedActions: {
      create: false,
      delete: false,
    },
  },

  fields: [
    {
      type: "string",
      name: "title",
      label: "Page Title",
      isTitle: true,
      required: true,
    },
    {
      type: "string",
      name: "seo_title",
      label: "Title for Google (50-60 characters, with | HackITA)",
    },
    {
      type: "string",
      name: "hero_title",
      label: "Visible title (H1)",
    },
    {
      type: "string",
      name: "description",
      label: "Description for Google (150-160 characters)",
      ui: {
        component: "textarea",
      },
    },
    {
      type: "string",
      name: "image_alt",
      label: "Image description",
    },
    {
      type: "image",
      name: "image",
      label: "Featured Image",
    },

    /* =====================
     * Main Content Section
     * ===================== */

    {
      type: "object",
      name: "content",
      label: "Main Content",
      fields: [
        {
          type: "boolean",
          name: "enable",
          label: "Enable Section",
        },
        {
          type: "string",
          name: "title",
          label: "Section Title",
        },
        {
          type: "string",
          name: "content",
          label: "Section Content",
          ui: {
            component: "textarea",
          },
        },
      ],
    },

    /* =====================
     * Cards Section
     * ===================== */

    {
      type: "object",
      name: "cards",
      label: "Cards Section",
      fields: [
        {
          type: "boolean",
          name: "enable",
          label: "Enable Section",
        },
        {
          type: "string",
          name: "title",
          label: "Section Title",
        },
        {
          type: "object",
          name: "card",
          label: "Cards",
          list: true,
          fields: [
            {
              type: "string",
              name: "title",
              label: "Card Title",
              required: true,
            },
            {
              type: "string",
              name: "content",
              label: "Card Content",
              ui: {
                component: "textarea",
              },
            },
          ],
        },
      ],
    },

    /* =====================
     * Extra Content Section
     * ===================== */

    {
      type: "object",
      name: "extra_content",
      label: "Extra Content",
      fields: [
        {
          type: "boolean",
          name: "enable",
          label: "Enable Section",
        },
        {
          type: "string",
          name: "title",
          label: "Section Title",
        },
        {
          type: "string",
          name: "content",
          label: "Section Content",
          ui: {
            component: "textarea",
          },
        },
      ],
    },

    /* =====================
     * FAQs Section
     * ===================== */

    {
      type: "object",
      name: "faqs",
      label: "FAQs Section",
      fields: [
        {
          type: "boolean",
          name: "enable",
          label: "Enable Section",
        },
        {
          type: "string",
          name: "title",
          label: "Section Title",
        },
        {
          type: "object",
          name: "faq",
          label: "FAQ Items",
          list: true,
          fields: [
            {
              type: "string",
              name: "title",
              label: "Question",
              required: true,
            },
            {
              type: "string",
              name: "content",
              label: "Answer",
              ui: {
                component: "textarea",
              },
            },
          ],
        },
      ],
    },
    {
      type: "rich-text",
      name: "body",
      label: "Text",
      isBody: true,
    },
  ],
};

export default About;
