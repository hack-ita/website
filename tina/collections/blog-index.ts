import { Collection } from "tinacms";

const BlogIndex: Collection = {
  name: "blogIndex",
  label: "Blog Page",

  path: "content/articoli",
  format: "md",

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
      name: "chiusura",
      label: "Last line of the page",
      ui: {
        component: "textarea",
      },
    },
    {
      type: "string",
      name: "description",
      label: "Page Description",
      ui: {
        component: "textarea",
      },
    },
    {
      type: "image",
      name: "image",
      label: "Featured Image",
    },
    {
      type: "rich-text",
      name: "body",
      label: "Text",
      isBody: true,
    },
  ],
};

export default BlogIndex;
